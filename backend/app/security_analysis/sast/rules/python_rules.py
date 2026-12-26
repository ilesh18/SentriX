import ast
import hashlib
from typing import Dict, List, Set

from app.security_analysis.sast.models import SastFinding

TAINT_SOURCE_NAMES = {"request", "query", "body", "form", "args", "params", "headers", "user_input"}


def _fid(rule_id: str, file_path: str, line: int) -> str:
    return f"sast-{hashlib.sha256(f'{rule_id}|{file_path}|{line}'.encode('utf-8')).hexdigest()[:10]}"


def _snippet(lines: List[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:160]
    return ""


def _expr_uses_taint(node: ast.AST, tainted_vars: Set[str]) -> bool:
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and (
            child.id in tainted_vars or child.id in TAINT_SOURCE_NAMES
        ):
            return True
    return False


def analyze_python_ast(source: str, rel_path: str) -> List[SastFinding]:
    """Analyze Python source code using Python's built-in AST."""
    findings: List[SastFinding] = []
    lines = source.splitlines()
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError:
        return findings

    # Lightweight intraprocedural taint tracking
    tainted_vars: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _expr_uses_taint(node.value, tainted_vars):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    tainted_vars.add(target.id)

        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                val = node.func.value.id if isinstance(node.func.value, ast.Name) else ""
                func_name = f"{val}.{node.func.attr}" if val else node.func.attr

            line = getattr(node, "lineno", 1)
            end_line = getattr(node, "end_lineno", line) or line
            snip = _snippet(lines, line)

            # 1. Dynamic code execution
            if func_name in ("eval", "exec"):
                tainted = any(_expr_uses_taint(a, tainted_vars) for a in node.args)
                findings.append(
                    SastFinding(
                        finding_id=_fid("py-dynamic-exec", rel_path, line),
                        rule_id="py-dynamic-exec",
                        category="Injection",
                        title=f"Unsafe Dynamic Code Execution ({func_name})",
                        description=f"Call to {func_name}() can execute arbitrary code.",
                        file_path=rel_path,
                        start_line=line,
                        end_line=end_line,
                        redacted_snippet=snip,
                        severity="High" if tainted else "Medium",
                        confidence="High" if tainted else "Medium",
                        evidence="Tainted input reaches dynamic evaluation sink" if tainted else f"AST call to {func_name}()",
                        detection_method="ast_taint" if tainted else "ast_pattern",
                        remediation="Avoid eval()/exec(); use safe parsers or explicit dispatch tables.",
                        cwe_id="CWE-95",
                        owasp_category="A03:2021-Injection",
                        validation_status="DETECTED" if tainted else "SUSPECTED",
                    )
                )

            # 2. Command execution (os.system or subprocess with shell=True)
            elif func_name == "os.system" or (
                func_name.startswith("subprocess.")
                and any(
                    kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                    for kw in node.keywords
                )
            ):
                tainted = any(_expr_uses_taint(a, tainted_vars) for a in node.args)
                findings.append(
                    SastFinding(
                        finding_id=_fid("py-cmd-exec", rel_path, line),
                        rule_id="py-cmd-exec",
                        category="Injection",
                        title="Unsafe Shell Command Execution",
                        description=f"Shell execution via {func_name} may allow command injection.",
                        file_path=rel_path,
                        start_line=line,
                        end_line=end_line,
                        redacted_snippet=snip,
                        severity="Critical" if tainted else "High",
                        confidence="High",
                        evidence="Tainted input reaches shell sink" if tainted else f"shell=True / {func_name} detected",
                        detection_method="ast_taint" if tainted else "ast_pattern",
                        remediation="Use subprocess.run([...], shell=False) with fixed argument arrays.",
                        cwe_id="CWE-78",
                        owasp_category="A03:2021-Injection",
                        validation_status="DETECTED" if tainted else "SUSPECTED",
                    )
                )

            # 3. SQL string formatting / concatenation in .execute()
            elif func_name.endswith(".execute") and node.args:
                arg0 = node.args[0]
                is_unsafe_sql = isinstance(arg0, (ast.JoinedStr, ast.BinOp)) or (
                    isinstance(arg0, ast.Name) and arg0.id in tainted_vars
                )
                if is_unsafe_sql:
                    findings.append(
                        SastFinding(
                            finding_id=_fid("py-sql-injection", rel_path, line),
                            rule_id="py-sql-injection",
                            category="Injection",
                            title="Potential SQL Injection via Dynamic Query",
                            description="SQL query appears to be constructed using string formatting or concatenation.",
                            file_path=rel_path,
                            start_line=line,
                            end_line=end_line,
                            redacted_snippet=snip,
                            severity="High",
                            confidence="High",
                            evidence="Dynamic/tainted SQL string passed to execute()",
                            detection_method="ast_taint",
                            remediation="Use parameterized queries or ORM bind parameters.",
                            cwe_id="CWE-89",
                            owasp_category="A03:2021-Injection",
                            validation_status="DETECTED",
                        )
                    )

            # 4. Weak cryptography
            elif func_name in ("hashlib.md5", "hashlib.sha1"):
                findings.append(
                    SastFinding(
                        finding_id=_fid("py-weak-hash", rel_path, line),
                        rule_id="py-weak-hash",
                        category="Cryptography",
                        title=f"Weak Hash Algorithm ({func_name})",
                        description="MD5/SHA-1 are cryptographically weak for security-sensitive hashing.",
                        file_path=rel_path,
                        start_line=line,
                        end_line=end_line,
                        redacted_snippet=snip,
                        severity="Medium",
                        confidence="Medium",
                        evidence=f"AST call to {func_name}()",
                        detection_method="ast_pattern",
                        remediation="Use SHA-256+ for integrity or Argon2/bcrypt for password hashing.",
                        cwe_id="CWE-328",
                        owasp_category="A02:2021-Cryptographic Failures",
                        validation_status="SUSPECTED",
                    )
                )

            # 5. Unsafe deserialization
            elif func_name in ("pickle.loads", "pickle.load"):
                findings.append(
                    SastFinding(
                        finding_id=_fid("py-unsafe-deserial", rel_path, line),
                        rule_id="py-unsafe-deserial",
                        category="Web Security",
                        title="Unsafe Deserialization (pickle)",
                        description="Deserializing untrusted data with pickle can lead to arbitrary code execution.",
                        file_path=rel_path,
                        start_line=line,
                        end_line=end_line,
                        redacted_snippet=snip,
                        severity="High",
                        confidence="High",
                        evidence=f"AST call to {func_name}()",
                        detection_method="ast_pattern",
                        remediation="Use JSON or a safe serialization format instead of pickle.",
                        cwe_id="CWE-502",
                        owasp_category="A08:2021-Software and Data Integrity Failures",
                        validation_status="DETECTED",
                    )
                )

            # 6. Disabled TLS verification
            elif any(
                kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            ):
                findings.append(
                    SastFinding(
                        finding_id=_fid("py-tls-disabled", rel_path, line),
                        rule_id="py-tls-disabled",
                        category="Web Security",
                        title="TLS Certificate Verification Disabled",
                        description="HTTP client call sets verify=False, disabling TLS certificate validation.",
                        file_path=rel_path,
                        start_line=line,
                        end_line=end_line,
                        redacted_snippet=snip,
                        severity="High",
                        confidence="High",
                        evidence="verify=False keyword argument detected",
                        detection_method="ast_pattern",
                        remediation="Remove verify=False and use valid CA certificates.",
                        cwe_id="CWE-295",
                        owasp_category="A02:2021-Cryptographic Failures",
                        validation_status="DETECTED",
                    )
                )

            # 7. Path traversal sink (open with tainted var)
            elif func_name == "open" and node.args and _expr_uses_taint(node.args[0], tainted_vars):
                findings.append(
                    SastFinding(
                        finding_id=_fid("py-path-traversal", rel_path, line),
                        rule_id="py-path-traversal",
                        category="File & Path Handling",
                        title="Potential Path Traversal in File Open",
                        description="Untrusted input reaches open() without validated path resolution.",
                        file_path=rel_path,
                        start_line=line,
                        end_line=end_line,
                        redacted_snippet=snip,
                        severity="High",
                        confidence="Medium",
                        evidence="Tainted variable passed to open()",
                        detection_method="ast_taint",
                        remediation="Resolve paths against a fixed base directory and reject '..' escapes.",
                        cwe_id="CWE-22",
                        owasp_category="A01:2021-Broken Access Control",
                        validation_status="SUSPECTED",
                    )
                )

    return findings
