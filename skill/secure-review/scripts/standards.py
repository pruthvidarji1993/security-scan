"""OWASP lists used by the report, read from owasp.org and genai.owasp.org on 2026-12-30.

Findings are stored with OWASP Top 10:2021 ids (what scanners report, and what saved history holds) and
converted here when shown, so an old finding is never relabelled by a reused id."""
import re

WEB_2025 = {"A01": "Broken Access Control", "A02": "Security Misconfiguration", "A03": "Software Supply Chain Failures",
            "A04": "Cryptographic Failures", "A05": "Injection", "A06": "Insecure Design", "A07": "Authentication Failures",
            "A08": "Software or Data Integrity Failures", "A09": "Security Logging and Alerting Failures",
            "A10": "Mishandling of Exceptional Conditions"}
FROM_2021 = {"A01": "A01", "A02": "A04", "A03": "A05", "A04": "A06", "A05": "A02", "A06": "A03", "A07": "A07",
             "A08": "A08", "A09": "A09", "A10": "A01"}  # server-side request forgery is now part of access control
EXCEPTION_CWE = {209, 248, 252, 391, 396, 397, 476, 636, 754, 755}
API_2023 = {"API1": "Broken Object Level Authorization", "API2": "Broken Authentication",
            "API3": "Broken Object Property Level Authorization", "API4": "Unrestricted Resource Consumption",
            "API5": "Broken Function Level Authorization", "API6": "Unrestricted Access to Sensitive Business Flows",
            "API7": "Server Side Request Forgery", "API8": "Security Misconfiguration",
            "API9": "Improper Inventory Management", "API10": "Unsafe Consumption of APIs"}
LLM_2026 = {"LLM01": "Prompt Injection", "LLM02": "Sensitive Information Disclosure", "LLM03": "Excessive Agency",
            "LLM04": "Supply Chain", "LLM05": "Data and Model Poisoning", "LLM06": "Unbounded Consumption",
            "LLM07": "Misinformation", "LLM08": "Hidden Context Exposure", "LLM09": "Vector and Embedding Weaknesses",
            "LLM10": "Improper Output Handling"}
API_CWE = {639: "API1", 287: "API2", 915: "API3", 770: "API4", 918: "API7"}  # only the unambiguous ones


def _cwe(f):
    m = re.search(r"\d+", str(f.get("cwe") or ""))
    return int(m[0]) if m else None


def web(f):
    """OWASP Top 10:2025 id of a finding, or None."""
    if str(f.get("owasp2025")) in WEB_2025:
        return f["owasp2025"]
    if _cwe(f) in EXCEPTION_CWE:
        return "A10"
    return FROM_2021.get(str(f.get("owasp")))


def api(f):
    return f["api"] if str(f.get("api")) in API_2023 else API_CWE.get(_cwe(f))


def llm(f):
    return f["llm"] if str(f.get("llm")) in LLM_2026 else None
