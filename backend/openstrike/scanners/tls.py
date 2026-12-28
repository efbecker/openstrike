"""Módulo TLS. Usa o sslyze, que traz o próprio OpenSSL e consegue testar protocolos que o do Debian não fala.

O sslyze roda em processo separado, com argumentos em lista: dá para encerrar de verdade no cancelamento
ou no limite de tempo, e uma falha nele não derruba o worker.
"""

import asyncio
import contextlib
import json
import ssl
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from ..netguard import Blocked, Unreachable
from ..scope import is_ip, url_host
from .base import TLS_CUT, Cve, Detected, ModuleResult, Progress, ScanContext, Severity, Sign
from .client import permissive_tls, was_cut

TIMEOUT = 240
MANY_INCOMPLETE = 3  # testes que caem no meio e já indicam bloqueio

_PROTOCOLS: dict[str, tuple[str, str, Severity | None]] = {
    "ssl_2_0_cipher_suites": ("--sslv2", "SSL 2.0", "critical"),
    "ssl_3_0_cipher_suites": ("--sslv3", "SSL 3.0", "high"),
    "tls_1_0_cipher_suites": ("--tlsv1", "TLS 1.0", "medium"),
    "tls_1_1_cipher_suites": ("--tlsv1_1", "TLS 1.1", "medium"),
    "tls_1_2_cipher_suites": ("--tlsv1_2", "TLS 1.2", None),
    "tls_1_3_cipher_suites": ("--tlsv1_3", "TLS 1.3", None),
}
_VULNERABILITIES = ("--heartbleed", "--openssl_ccs", "--robot", "--compression", "--reneg")
_WEAK_MARKERS = {
    "_NULL_": "sem criptografia",
    "_anon_": "sem autenticação",
    "EXPORT": "nível de exportação",
    "_RC4_": "RC4",
    "_RC2_": "RC2",
    "_DES_": "DES",
    "3DES": "3DES",
    "_MD5": "MD5",
}


async def scan(ctx: ScanContext, progress: Progress) -> ModuleResult:
    if ctx.https_port is None:
        return ModuleResult("tls", "skipped", ["O alvo foi cadastrado só com HTTP."])
    await progress(0.0, "Conectando por TLS")
    try:
        ip = await ctx.guard.connect_ip(ctx.host, ctx.https_port)
    except Unreachable as exc:
        if exc.refused:
            return ModuleResult("tls", "skipped", [f"{exc} Não há TLS para analisar."])
        return ModuleResult("tls", "skipped" if ctx.web_optional else "failed", [str(exc)])
    except Blocked as exc:
        return ModuleResult("tls", "failed", [str(exc)])

    await progress(0.1, "Testando protocolos, cifras e certificado")
    try:
        data = await _run_sslyze(ctx, ip)
    except TimeoutError:
        slow = Sign("A análise TLS passou do limite de tempo.", sure=False)
        return ModuleResult("tls", "failed", [slow.text], signs=[slow])
    except (OSError, ValueError, LookupError) as exc:
        return ModuleResult("tls", "failed", [f"A análise TLS não terminou. {exc}"])
    if data["scan_result"] is None:
        if await _tls_cut(ctx, ip):
            cut = TLS_CUT.format(port=ctx.https_port)
            return ModuleResult("tls", "failed", [cut], signs=[Sign(cut)])
        return ModuleResult("tls", "failed", [f"A porta {ctx.https_port} aceita conexões, mas não fala TLS."])
    await progress(0.95, "Conferindo a confiança do certificado")
    trust = await _verify_trust(ctx, ip)
    result = analyze(ctx, data["scan_result"], trust, datetime.now(UTC))
    if ctx.cdn:
        result.notes.append(
            f"O certificado e os protocolos são os que o {ctx.cdn.name} entrega aos visitantes. Os ajustes são feitos "
            "no painel dele, e o TLS do servidor de origem não foi verificado."
        )
    return result


async def _tls_cut(ctx: ScanContext, ip: str) -> bool:
    """O sslyze não completou o TLS. Verdadeiro se a conexão é cortada, e não se o serviço só fala outra coisa."""
    try:
        async with asyncio.timeout(15):
            _, writer = await asyncio.open_connection(
                ip, ctx.https_port, ssl=permissive_tls(), server_hostname=ctx.host
            )
        writer.close()
    except (OSError, TimeoutError) as exc:
        return was_cut(exc)
    return True  # uma conexão isolada passa, mas as do teste foram barradas


@dataclass(frozen=True)
class Trust:
    """`trusted` nulo: não foi possível concluir, e `reason` diz por quê."""

    trusted: bool | None
    reason: str = ""


async def _verify_trust(ctx: ScanContext, ip: str) -> Trust:
    """Valida só a cadeia, com as CAs do sistema e a CA interna configurada.

    O sslyze também valida, mas com as regras de CAs públicas, que reprovam CAs internas comuns, e junto com
    o nome do site, que aqui é uma checagem à parte.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    context.set_ciphers("DEFAULT:@SECLEVEL=0")
    context.options |= ssl.OP_LEGACY_SERVER_CONNECT
    if ctx.extra_ca_file:
        try:
            context.load_verify_locations(cafile=ctx.extra_ca_file)
        except (OSError, ssl.SSLError):
            return Trust(None, "O arquivo de OPENSTRIKE_EXTRA_CA_FILE não pôde ser lido.")
    try:
        async with asyncio.timeout(15):
            _, writer = await asyncio.open_connection(ip, ctx.https_port, ssl=context, server_hostname=ctx.host)
        writer.close()
    except ssl.SSLCertVerificationError as exc:
        return Trust(False, exc.verify_message)
    except (OSError, TimeoutError):
        return Trust(None, "Não foi possível conferir a cadeia do certificado.")
    return Trust(True)


async def _run_sslyze(ctx: ScanContext, ip: str) -> dict[str, Any]:
    flags = [flag for flag, _, _ in _PROTOCOLS.values()] + ["--certinfo"]
    if ctx.full:
        flags += _VULNERABILITIES
    # O host já passou por normalize_host e o IP pelo NetGuard; nenhum dos dois pode começar com "-".
    server = f"{url_host(ctx.host)}:{ctx.https_port}"
    if not is_ip(ctx.host):
        server += f"{{{ip if ':' not in ip else f'[{ip}]:{ctx.https_port}'}}}"
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "sslyze",
        "--tls_config",
        "disable",
        *flags,
        "--json_out",
        "-",
        server,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        stdout, _ = await asyncio.wait_for(process.communicate(), TIMEOUT)
    finally:
        if process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
            await process.wait()
    if process.returncode != 0:
        raise ValueError(f"O sslyze terminou com código {process.returncode}.")
    return json.loads(stdout)["server_scan_results"][0]


def analyze(ctx: ScanContext, scan_result: dict[str, Any], trust: Trust, now: datetime) -> ModuleResult:
    result = ModuleResult("tls")
    incomplete: list[str] = []

    def outcome(name: str, label: str) -> dict[str, Any] | None:
        attempt = scan_result[name]
        if attempt["status"] == "COMPLETED":
            return attempt["result"]
        incomplete.append(label)
        return None

    _check_protocols(ctx, result, {k: outcome(k, v[1]) for k, v in _PROTOCOLS.items()})
    if certificate := outcome("certificate_info", "certificado"):
        for deployment in certificate["certificate_deployments"][:1]:
            _check_certificate(ctx, result, deployment, trust, now)
    if ctx.full:
        _check_vulnerabilities(result, outcome)
    if incomplete:
        result.partial(f"Não foi possível verificar: {', '.join(incomplete)}.")
        if len(incomplete) >= MANY_INCOMPLETE:
            result.signs.append(Sign(f"{len(incomplete)} testes de TLS começaram, mas a conexão caiu antes do fim."))
    return result


def _check_protocols(ctx: ScanContext, result: ModuleResult, protocols: dict[str, dict | None]) -> None:
    where = ("Servidor", f"{url_host(ctx.host)}:{ctx.https_port}")
    enabled: list[str] = []
    weak: dict[str, str] = {}
    legacy = []
    offers_forward_secrecy = False
    for key, (_, label, severity) in _PROTOCOLS.items():
        data = protocols[key]
        if data is None or not data["is_tls_version_supported"]:
            continue
        enabled.append(label)
        names = [c["cipher_suite"]["name"] for c in data["accepted_cipher_suites"]]
        if severity:
            legacy.append(
                Detected(
                    "tls.legacy_protocol",
                    severity,
                    f"O servidor ainda aceita conexões com {label}.",
                    [where, ("Protocolo", label), ("Cifras aceitas", str(len(names)))],
                    title=f"{label} ativo",
                    discriminator=label,
                )
            )
        for name in names:
            reasons = [why for marker, why in _WEAK_MARKERS.items() if marker in name]
            if reasons:
                weak[name] = ", ".join(dict.fromkeys(reasons))
        offers_forward_secrecy |= label == "TLS 1.3" or any("DHE_" in n for n in names)

    complete = all(d is not None for d in protocols.values())
    result.facts.append(("Protocolos ativos", ", ".join(enabled) or "nenhum identificado"))
    result.findings += legacy
    if complete:
        result.evaluated.add("tls.legacy_protocol")
    if protocols["tls_1_3_cipher_suites"] is not None:
        result.check(
            "tls.modern_missing",
            None
            if "TLS 1.3" in enabled
            else Detected(
                "tls.modern_missing",
                "info",
                "O servidor não aceita TLS 1.3.",
                [where, ("Protocolos ativos", ", ".join(enabled) or "nenhum")],
                tentative=True,
            ),
        )
    if weak:
        broken = any(m in n for n in weak for m in ("_NULL_", "_anon_", "EXPORT", "_RC4_", "_DES_", "_RC2_"))
        result.findings.append(
            Detected(
                "tls.weak_cipher",
                "high" if broken else "medium",
                f"O servidor aceita {len(weak)} {'cifra fraca' if len(weak) == 1 else 'cifras fracas'}.",
                [where, *list(weak.items())[:30]],
            )
        )
    if complete:
        result.evaluated.add("tls.weak_cipher")
        if enabled:
            result.check(
                "tls.forward_secrecy",
                None
                if offers_forward_secrecy
                else Detected(
                    "tls.forward_secrecy",
                    "medium",
                    "Nenhuma das cifras aceitas oferece sigilo futuro.",
                    [where, ("Protocolos ativos", ", ".join(enabled))],
                    tentative=True,
                ),
            )


def _name_matches(pattern: str, host: str) -> bool:
    pattern, host = pattern.lower().rstrip("."), host.lower()
    if pattern.startswith("*."):
        return host.partition(".")[2] == pattern[2:] and bool(host.partition(".")[0])
    return pattern == host


def _common_name(name: x509.Name) -> str:
    values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(values[0].value) if values else name.rfc4514_string()


def _check_certificate(ctx: ScanContext, result: ModuleResult, deployment: dict, trust: Trust, now: datetime) -> None:
    leaf = x509.load_pem_x509_certificate(deployment["received_certificate_chain"][0]["as_pem"].encode())
    try:
        sans = leaf.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        dns_names = list(sans.get_values_for_type(x509.DNSName))  # type: ignore[attr-defined]
        ip_names = [str(i) for i in sans.get_values_for_type(x509.IPAddress)]  # type: ignore[attr-defined]
    except (x509.ExtensionNotFound, ValueError):
        dns_names, ip_names = [], []
    names = dns_names + ip_names
    expires, starts = leaf.not_valid_after_utc, leaf.not_valid_before_utc
    days = (expires - now).days
    shown_names = ", ".join(names[:15]) + (f" e mais {len(names) - 15}" if len(names) > 15 else "")
    base = [
        ("Emitido para", _common_name(leaf.subject)),
        ("Emitido por", _common_name(leaf.issuer)),
        ("Válido até", expires.strftime("%d/%m/%Y %H:%M UTC")),
    ]
    result.facts += [*base, ("Nomes cobertos (SAN)", shown_names or "nenhum")]

    out_of_date = expires <= now or starts > now
    expired = expiring = None
    if expires <= now:
        expired = Detected("tls.cert_expired", "critical", f"O certificado venceu há {-days} dias.", base)
    elif starts > now:
        start = ("Válido a partir de", starts.strftime("%d/%m/%Y %H:%M UTC"))
        expired = Detected("tls.cert_expired", "high", "O certificado ainda não começou a valer.", [*base, start])
    elif days < 30:
        expiring = Detected(
            "tls.cert_expiring",
            "high" if days < 7 else "medium" if days < 15 else "low",
            f"O certificado vence em {days} dias." if days != 1 else "O certificado vence em 1 dia.",
            base,
        )
    result.check("tls.cert_expired", expired)
    result.check("tls.cert_expiring", expiring)

    if is_ip(ctx.host):
        matches, severity = ctx.host in ip_names, "low"
    else:
        matches, severity = any(_name_matches(n, ctx.host) for n in dns_names), "high"
    result.check(
        "tls.cert_hostname",
        None
        if matches
        else Detected(
            "tls.cert_hostname",
            severity,  # type: ignore[arg-type]
            f"O certificado não inclui {ctx.host} na lista de nomes.",
            [("Endereço do alvo", ctx.host), ("Nomes cobertos (SAN)", shown_names or "nenhum")],
        ),
    )

    # Um certificado vencido nunca valida, então a confiança só é avaliada dentro do prazo.
    if not out_of_date and trust.trusted is None:
        result.partial(trust.reason)
    elif not out_of_date:
        result.check(
            "tls.cert_untrusted",
            None
            if trust.trusted
            else Detected(
                "tls.cert_untrusted",
                "medium",
                "O certificado é autoassinado."
                if leaf.issuer == leaf.subject
                else "O certificado não leva a nenhuma autoridade certificadora conhecida.",
                [*base, ("Motivo (OpenSSL)", trust.reason)],
            ),
        )

    key = leaf.public_key()
    problems = []
    if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
        problems.append(("Chave", f"{key.key_size} bits"))
    elif isinstance(key, ec.EllipticCurvePublicKey) and key.key_size < 224:
        problems.append(("Chave", f"{key.curve.name}, {key.key_size} bits"))
    algorithm = leaf.signature_hash_algorithm
    if algorithm is not None and algorithm.name in ("md5", "sha1"):
        problems.append(("Assinatura", algorithm.name.upper()))
    result.check(
        "tls.cert_weak",
        Detected("tls.cert_weak", "high", "O certificado usa chave ou assinatura fraca.", problems)
        if problems
        else None,
    )


def _check_vulnerabilities(result: ModuleResult, outcome: Any) -> None:
    def simple(
        name: str, label: str, check_id: str, severity: Severity, text: str, vulnerable: Any, cve: str = ""
    ) -> None:
        data = outcome(name, label)
        if data is not None:
            cves = (Cve(cve, confirmed=True),) if cve else ()
            found = Detected(check_id, severity, text, [("Teste", label), ("Resultado", "Vulnerável")], cves=cves)
            result.check(check_id, found if vulnerable(data) else None)

    simple(
        "heartbleed",
        "Heartbleed",
        "tls.heartbleed",
        "critical",
        "O servidor respondeu ao teste do Heartbleed como vulnerável.",
        lambda d: d["is_vulnerable_to_heartbleed"],
        "CVE-2014-0160",
    )
    simple(
        "openssl_ccs_injection",
        "injeção de CCS",
        "tls.ccs_injection",
        "high",
        "O servidor aceitou uma mensagem fora de ordem que deveria recusar.",
        lambda d: d["is_vulnerable_to_ccs_injection"],
        "CVE-2014-0224",
    )
    # Sem CVE: o ROBOT tem um para cada fabricante, e o teste não diz qual é o deste servidor.
    simple(
        "robot",
        "ROBOT",
        "tls.robot",
        "high",
        "O servidor responde de forma diferente a mensagens RSA inválidas.",
        lambda d: d["robot_result"].startswith("VULNERABLE"),
    )
    simple(
        "tls_compression",
        "compressão TLS",
        "tls.compression",
        "medium",
        "O servidor aceita compressão na conexão TLS.",
        lambda d: d["supports_compression"],
        "CVE-2012-4929",
    )
    simple(
        "session_renegotiation",
        "renegociação TLS",
        "tls.renegotiation",
        "medium",
        "O servidor não oferece renegociação segura.",
        lambda d: not d["supports_secure_renegotiation"],
        "CVE-2009-3555",
    )
