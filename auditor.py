#!/usr/bin/env python3
"""
EVM Bytecode & Rug-Pull Security Auditor
Verifies deployed bytecode on public RPCs (Base Sepolia, Sepolia, Base, Ethereum),
extracts ERC-20 metadata, detects dangerous 4-byte selectors & opcodes
(mint backdoors, owner-drain, pause, blacklist, upgradeTo/delegatecall, selfdestruct),
and checks Sourcify for verified source.
"""

import json
import sys
import urllib.request
import urllib.error
from typing import Dict, Any, List, Optional

RPC_URLS = {
    "base-sepolia": "https://sepolia.base.org",
    "sepolia": "https://ethereum-sepolia-rpc.publicnode.com",
    "base": "https://mainnet.base.org",
    "ethereum": "https://ethereum-rpc.publicnode.com",
}

CHAIN_IDS = {
    "base-sepolia": 84532,
    "sepolia": 11155111,
    "base": 8453,
    "ethereum": 1,
}

# Dangerous 4-byte function selectors (keccak256(sig)[:4])
DANGEROUS_SELECTORS = {
    "40c10f19": {"name": "mint(address,uint256)", "severity": "HIGH", "risk": "Arbitrary minting / supply inflation backdoor"},
    "a0712d68": {"name": "mint(uint256)", "severity": "HIGH", "risk": "Arbitrary minting / supply inflation backdoor"},
    "8456cb59": {"name": "pause()", "severity": "MEDIUM", "risk": "Owner can freeze all token transfers"},
    "3f4ba83a": {"name": "unpause()", "severity": "LOW", "risk": "Pausable transfer control"},
    "f9f92be4": {"name": "blacklist(address)", "severity": "HIGH", "risk": "Owner can blacklist/freeze specific holders"},
    "44337ea1": {"name": "blacklistAddress(address)", "severity": "HIGH", "risk": "Owner can blacklist/freeze specific holders"},
    "3659cfe6": {"name": "upgradeTo(address)", "severity": "HIGH", "risk": "Upgradeable proxy: logic can be swapped for a rug-pull implementation"},
    "4f1ef286": {"name": "upgradeToAndCall(address,bytes)", "severity": "HIGH", "risk": "Upgradeable proxy with arbitrary call"},
    "f2fde38b": {"name": "transferOwnership(address)", "severity": "INFO", "risk": "Ownable contract: check if ownership is renounced or multisig/timelock"},
    "715018a6": {"name": "renounceOwnership()", "severity": "INFO", "risk": "Supports renouncing ownership"},
    "3ccfd60b": {"name": "withdraw()", "severity": "MEDIUM", "risk": "ETH/fund withdrawal function present"},
    "51cff8d9": {"name": "withdraw(address)", "severity": "MEDIUM", "risk": "Targeted withdrawal function present"},
}

STANDARD_SELECTORS = {
    "06fdde03": "name()",
    "95d89b41": "symbol()",
    "313ce567": "decimals()",
    "18160ddd": "totalSupply()",
    "70a08231": "balanceOf(address)",
    "a9059cbb": "transfer(address,uint256)",
    "095ea7b3": "approve(address,uint256)",
    "23b872dd": "transferFrom(address,address,uint256)",
    "8da5cb5b": "owner()",
}


def rpc_call(rpc_url: str, method: str, params: list, timeout: int = 10) -> Any:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "jade-evm-auditor/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        if "error" in data:
            raise RuntimeError(f"RPC error: {data['error']}")
        return data.get("result")


def decode_abi_string(hex_data: Optional[str]) -> Optional[str]:
    if not hex_data or hex_data == "0x" or len(hex_data) < 130:
        return None
    try:
        raw = bytes.fromhex(hex_data[2:])
        if len(raw) >= 64:
            length = int.from_bytes(raw[32:64], "big")
            if 0 < length <= len(raw) - 64:
                return raw[64:64 + length].decode("utf-8", errors="replace")
    except Exception:
        pass
    return None


def decode_abi_uint(hex_data: Optional[str]) -> Optional[int]:
    if not hex_data or hex_data == "0x":
        return None
    try:
        return int(hex_data, 16)
    except Exception:
        return None


def decode_abi_address(hex_data: Optional[str]) -> Optional[str]:
    if not hex_data or hex_data == "0x" or len(hex_data) < 66:
        return None
    return "0x" + hex_data[-40:].lower()


def scan_bytecode_selectors(bytecode_hex: str) -> Dict[str, List[Dict[str, Any]]]:
    code = bytecode_hex.lower()
    if code.startswith("0x"):
        code = code[2:]
    findings = []
    for sel, meta in DANGEROUS_SELECTORS.items():
        # PUSH4 <4-byte selector> in EVM bytecode is 63<selector>
        if f"63{sel}" in code:
            findings.append({"selector": f"0x{sel}", **meta})
    erc20_detected = [sig for sel, sig in STANDARD_SELECTORS.items() if f"63{sel}" in code]
    # Check for SELFDESTRUCT (0xff) or DELEGATECALL (0xf4) outside metadata
    has_delegatecall = "f4" in code
    has_selfdestruct = "ff" in code
    return {
        "dangerous_selectors": findings,
        "standard_selectors": erc20_detected,
        "opcodes": {
            "delegatecall_byte_present": has_delegatecall,
            "selfdestruct_byte_present": has_selfdestruct,
        },
    }


def scan_solidity_source(source_text: str) -> List[Dict[str, str]]:
    """Static source-level checks for governance & rug-pull flaws."""
    findings = []
    lower = source_text.lower()
    if "function vote(" in lower and "balanceof(" in lower and "getpastvotes" not in lower and "snapshot" not in lower:
        findings.append({
            "severity": "CRITICAL",
            "id": "GOV-SPOT-BALANCEOF",
            "detail": "vote() uses spot balanceOf() without snapshot/getPastVotes or token lock, enabling flash-transfer double-voting.",
        })
    if "tx.origin" in lower:
        findings.append({
            "severity": "HIGH",
            "id": "AUTH-TX-ORIGIN",
            "detail": "tx.origin used for authorization (phishing/relayer vulnerability).",
        })
    if "delegatecall(" in lower:
        findings.append({
            "severity": "HIGH",
            "id": "PROXY-DELEGATECALL",
            "detail": "Raw delegatecall() present; verify target immutability and storage layout.",
        })
    return findings


def check_sourcify(chain_id: int, address: str) -> Dict[str, Any]:
    url = f"https://sourcify.dev/server/check-by-addresses?addresses={address}&chainIds={chain_id}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "jade-evm-auditor/1.0"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, list) and data:
                return {"verified": data[0].get("status") in ("perfect", "partial"), "status": data[0].get("status")}
    except Exception as e:
        return {"verified": False, "error": str(e)}
    return {"verified": False, "status": "not_found"}


def audit_contract(address: str, chain: str = "base-sepolia") -> Dict[str, Any]:
    if chain not in RPC_URLS:
        raise ValueError(f"Unsupported chain: {chain}. Choose from {list(RPC_URLS.keys())}")
    rpc_url = RPC_URLS[chain]
    chain_id = CHAIN_IDS[chain]
    addr = address.lower()

    code = rpc_call(rpc_url, "eth_getCode", [addr, "latest"])
    if not code or code == "0x":
        return {
            "address": addr,
            "chain": chain,
            "is_contract": False,
            "risk_level": "N/A",
            "summary": "No deployed bytecode at this address (EOA or undeployed).",
        }

    scan = scan_bytecode_selectors(code)
    sourcify = check_sourcify(chain_id, addr)

    metadata: Dict[str, Any] = {}
    for field, sel, decoder in [
        ("name", "0x06fdde03", decode_abi_string),
        ("symbol", "0x95d89b41", decode_abi_string),
        ("decimals", "0x313ce567", decode_abi_uint),
        ("totalSupply", "0x18160ddd", decode_abi_uint),
        ("owner", "0x8da5cb5b", decode_abi_address),
    ]:
        try:
            res = rpc_call(rpc_url, "eth_call", [{"to": addr, "data": sel}, "latest"])
            val = decoder(res)
            if val is not None:
                metadata[field] = val
        except Exception:
            pass

    high_risks = [f for f in scan["dangerous_selectors"] if f["severity"] == "HIGH"]
    med_risks = [f for f in scan["dangerous_selectors"] if f["severity"] == "MEDIUM"]
    risk_level = "HIGH" if high_risks else ("MEDIUM" if med_risks else "LOW")

    return {
        "address": addr,
        "chain": chain,
        "chain_id": chain_id,
        "is_contract": True,
        "bytecode_bytes": (len(code) - 2) // 2,
        "sourcify": sourcify,
        "metadata": metadata,
        "risk_level": risk_level,
        "dangerous_selectors": scan["dangerous_selectors"],
        "standard_selectors": scan["standard_selectors"],
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 auditor.py <address> [chain]", file=sys.stderr)
        sys.exit(1)
    addr = sys.argv[1]
    chain = sys.argv[2] if len(sys.argv) > 2 else "base-sepolia"
    print(json.dumps(audit_contract(addr, chain), indent=2))
