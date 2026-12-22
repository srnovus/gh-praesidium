# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Bryan Javier Ramos Caceres
"""Conectores de escaneres adicionales.

Cada funcion recibe (ruta, raiz, archivos, ejecutar) y devuelve (hallazgos, avisos).
Un hallazgo es: regla, gravedad, categoria, archivo, linea, titulo, arreglo, huella.

Regla de oro: el proyecto revisado no es de confianza. Los programas corren en una
carpeta temporal y con archivos sueltos, para que no carguen configuracion ajena
que podria ejecutar codigo. Si algo falla se lanza un error: nunca se da por limpio.
"""
import json, re, shutil, tempfile
from pathlib import Path

NIVEL = {"CRITICAL": "critica", "ERROR": "alta", "HIGH": "alta", "WARNING": "media", "MEDIUM": "media",
         "MODERATE": "media", "LOW": "baja", "INFO": "baja", "NOTE": "baja", "STYLE": "baja"}
nivel = lambda x, d="media": NIVEL.get(str(x or "").upper(), d)


def lotes(lista, n=200):
    for i in range(0, len(lista), n):
        yield [str(x) for x in lista[i:i + n]]


def correr(ejecutar, orden, validos, cwd=None, crudo=False):
    """Corre fuera del proyecto y exige una respuesta que se entienda."""
    with tempfile.TemporaryDirectory() as tmp:
        r = ejecutar(orden, cwd or tmp)
    if r.returncode not in validos:
        raise RuntimeError(f"terminó con código {r.returncode}")
    if crudo:
        return r
    try:
        return json.loads(r.stdout)
    except ValueError:
        raise RuntimeError("no dio una respuesta que se pueda leer") from None


def fallos(errores, que="archivos que no pudo leer"):
    return [f"{len(errores)} {que}"] if errores else []


def bandit(ruta, raiz, archivos, ejecutar):
    res, av = [], []
    for l in lotes(archivos):
        d = correr(ejecutar, [ruta, "-f", "json", "-q", "--exit-zero", "-s", "B101,B404,B703", *l], {0})
        av += d.get("errors") or []
        for x in d["results"]:
            g = "media" if x["test_id"] == "B324" or x["issue_confidence"] == "LOW" else nivel(x["issue_severity"])
            res.append(("bandit:" + x["test_id"], g, "codigo", x["filename"], x["line_number"],
                        x["issue_text"], x.get("more_info", ""), ""))
    return res, fallos(av)


def ruff(ruta, raiz, archivos, ejecutar):
    res = []
    for l in lotes(archivos):
        for x in correr(ejecutar, [ruta, "check", "--isolated", "--no-cache", "--exit-zero", "--select", "S",
                                   "--ignore", "S101,S404", "--output-format", "json", *l], {0}):
            res.append(("ruff:" + str(x["code"]), "media", "codigo", x["filename"], x["location"]["row"], x["message"],
                        x.get("url") or "", ""))
    return res, []


def _libsast(d, claves, prefijo):
    if not any(k in d for k in claves):
        raise RuntimeError("respuesta incompleta")
    res = []
    for k in claves:
        for regla, x in (d.get(k) or {}).items():
            m = x.get("metadata") or {}
            for f in x.get("files") or []:
                res.append((f"{prefijo}:{regla}", nivel(m.get("severity")), "codigo", f["file_path"],
                            (f.get("match_lines") or [0])[0], m.get("description", ""), m.get("cwe", ""), ""))
    if d.get("errors") and not res:
        raise RuntimeError("no pudo analizar el código")
    return res, fallos(d.get("errors"), "errores de análisis")


def njsscan(ruta, raiz, archivos, ejecutar):
    res, av = [], []
    for l in lotes(archivos):
        a, b = _libsast(correr(ejecutar, [ruta, "--json", *l], {0, 1}), ("nodejs", "templates"), "njsscan")
        res += a; av += b
    return res, av


def mobsfscan(ruta, raiz, archivos, ejecutar):
    a, b = [], []
    for l in lotes(archivos):
        x, y = _libsast(correr(ejecutar, [ruta, "--json", *l], {0, 1}), ("results",), "mobsfscan")
        a += x; b += y
    return a, b


GRAVE = re.compile(r"(?i)public|0\.0\.0\.0|privileged|hard ?coded|secret|injection|write-all|wildcard|admin")
MEDIO = re.compile(r"(?i)encrypt|root|tls|https|user|immutable|authenti")


def checkov(ruta, raiz, archivos, ejecutar):
    # Con -d cargaria .checkov.yaml del proyecto, que puede traer codigo Python. Por eso va archivo por archivo.
    res, av = [], []
    for l in lotes(archivos, 100):
        d = correr(ejecutar, [ruta, "-o", "json", "--compact", "--quiet", "--skip-download", "--soft-fail", "-f", *l], {0})
        for t in d if isinstance(d, list) else [d]:
            r = t.get("results") or {}
            av += r.get("parsing_errors") or []
            for x in r.get("failed_checks") or []:
                n = x.get("check_name") or ""
                g = nivel(x["severity"]) if x.get("severity") else "alta" if GRAVE.search(n) else "media" if MEDIO.search(n) else "baja"
                res.append(("checkov:" + x["check_id"], g, "infraestructura", x.get("file_abs_path") or x["file_path"],
                            (x.get("file_line_range") or [0])[0], n, x.get("guideline") or "", x.get("resource") or ""))
    return res, fallos(av)


def hadolint(ruta, raiz, archivos, ejecutar):
    res = []
    for l in lotes(archivos):
        for x in correr(ejecutar, [ruta, "--no-fail", "-f", "json", *l], {0}):
            g = "media" if x["level"] == "error" or x["code"] in {"DL3002", "DL3004", "DL3064"} else "baja"
            if x["level"] in ("error", "warning"):
                res.append(("hadolint:" + x["code"], g, "docker", x["file"], x["line"], x["message"], "", ""))
    return res, []


def actionlint(ruta, raiz, archivos, ejecutar):
    res = []
    for f in archivos:
        d = correr(ejecutar, [ruta, "-shellcheck=", "-pyflakes=", "-format", "{{json .}}", str(f)], {0, 1})
        for x in d or []:
            peligro = "untrusted" in x["message"]
            res.append(("actionlint:" + x["kind"], "alta" if peligro else "baja", "ci", str(f), x["line"], x["message"],
                        "Pásalo por env y úsalo entre comillas" if peligro else "", ""))
    return res, []


def shellcheck(ruta, raiz, archivos, ejecutar):
    res = []
    for l in lotes(archivos):
        for x in correr(ejecutar, [ruta, "--norc", "-S", "warning", "-f", "json", *l], {0, 1}):
            g = "alta" if x["code"] == 2115 else "media" if x["level"] == "error" else "baja"
            res.append((f"shellcheck:SC{x['code']}", g, "codigo", x["file"], x["line"], x["message"], "", ""))
    return res, []


def flawfinder(ruta, raiz, archivos, ejecutar):
    res = []
    for l in lotes(archivos):
        d = correr(ejecutar, [ruta, "--sarif", "--quiet", *l], {0})
        res += [(r, "media" if g == "alta" else "baja", *resto) for r, g, *resto in sarif(d) if g != "baja"]
    return res, []


def betterleaks(ruta, raiz, archivos, ejecutar):
    res = []
    for modo in ["dir"] + (["git"] if (raiz / ".git").exists() else []):
        with tempfile.TemporaryDirectory() as tmp:
            sal = Path(tmp, "r.json")
            correr(ejecutar, [ruta, "git" if modo == "git" else "fs", str(raiz), "-o", str(sal), "--redact", "--exit-code", "0"],
                   {0}, crudo=True)
            if not sal.exists():
                raise RuntimeError("no escribió su reporte")
            d = json.loads(sal.read_text(encoding="utf-8"))
        for x in d["findings"] or []:
            lug, at = x["location"], x.get("attributes") or {}
            arch = lug["path"]
            if modo == "dir" and re.search(r"(^|/)(\.git/.*|\.env[^/]*)$", arch):
                continue
            com = str(at.get("git.sha") or "")[:8]
            com = f", commit {com}" if re.fullmatch(r"[0-9a-f]{8}", com) else ""
            g = "critica" if x.get("confidence") == "high" else "media"
            if x["rule_id"].startswith("generic") or re.search(r"(?i)(example|sample|template|ejemplo)[^/]*$", arch):
                g = "baja"
            res.append(("betterleaks:" + x["rule_id"], g, "secretos", arch, lug.get("start_line") or 0,
                        "Llave o contraseña filtrada" + (f" (en el historial{com})" if modo == "git" else ""),
                        "Cámbiala primero. Borrarla del código no basta", str((x.get("match") or {}).get("fingerprint") or arch) + modo))
    return res, []


def detect_secrets(ruta, raiz, archivos, ejecutar):
    # Fuera de la carpeta del proyecto responde "sin secretos" aunque los haya. No carga configuracion por si solo.
    res = []
    rel = [f.relative_to(raiz).as_posix() for f in archivos]
    for l in lotes(["./" + r for r in rel]):
        d = correr(ejecutar, [ruta, "scan", "--no-verify", "--disable-plugin", "Base64HighEntropyString",
                              "--disable-plugin", "HexHighEntropyString", "--all-files", *l], {0}, cwd=raiz)
        for xs in d["results"].values():
            for x in xs:
                res.append(("detect-secrets:" + x["type"], "alta", "secretos", x["filename"], x["line_number"],
                            f"Posible secreto en el código ({x['type']})", "Si es real, cámbialo y sácalo del código", x["hashed_secret"][:12]))
    return res, ["detect-secrets no revisa el historial de Git"]


def picklescan(ruta, raiz, archivos, ejecutar):
    res = []
    for f in archivos:
        r = correr(ejecutar, [ruta, "-p", str(f)], {0, 1}, crudo=True)
        if "Scanned files: 0" in r.stdout or "Scanned files:" not in r.stdout:
            raise RuntimeError("no pudo leer un modelo")
        if r.returncode == 1:
            m = re.search(r"dangerous import '([^']+)'", r.stdout)
            res.append(("modelo-peligroso", "critica", "ia", str(f), 0,
                        "El modelo ejecuta código al abrirse" + (f" ({m.group(1)})" if m else ""),
                        "No lo abras. Consigue la versión safetensors de una fuente confiable", str(f.name)))
    return res, []


def skillspector(ruta, raiz, archivos, ejecutar):
    res, av = [], []
    carpetas = sorted({f.parent for f in archivos})
    if len(carpetas) > 10:
        av.append(f"skills: solo revisé 10 de {len(carpetas)}")
    for c in carpetas[:10]:
        d = correr(ejecutar, [ruta, "scan", str(c), "--no-llm", "--format", "json"], {0, 1})
        if not d.get("execution_successful", True):
            raise RuntimeError("no terminó el análisis")
        for x in d["issues"]:
            lug = x.get("location") or {}
            res.append(("skillspector:" + x["id"], nivel(x["severity"]), "ia", str(c / (lug.get("file") or "SKILL.md")),
                        lug.get("start_line") or 0, f"Skill sospechoso: {x.get('category')}, {x.get('pattern')}",
                        x.get("remediation") or "", x.get("match_fingerprint") or ""))
    return res, av


def lockfile_lint(ruta, raiz, archivos, ejecutar):
    # Corre fuera del proyecto: su configuracion puede ser un .js que se ejecuta.
    res = []
    for f in archivos:
        r = correr(ejecutar, [ruta, "--path", str(f), "--type", "yarn" if f.name == "yarn.lock" else "npm",
                              "--validate-https", "--allowed-hosts", "npm", "yarn", "--format", "plain"], {0, 1}, crudo=True)
        texto = r.stdout + r.stderr
        hallados = re.findall(r"detected invalid (protocol|host\(s\)) for package: (\S+)", texto)
        if r.returncode and not hallados:
            raise RuntimeError("no pudo leer el archivo de bloqueo")
        for tipo, paq in hallados:
            n = re.sub(r"-[0-9a-f]{40}$", "", paq)
            http = tipo == "protocol"
            res.append(("bloqueo-" + ("sin-https" if http else "origen"), "alta" if http else "media", "dependencias", str(f), 0,
                        f"{n} se descarga " + ("sin HTTPS" if http else "de un sitio que no es el registro oficial"),
                        "Confirma el origen y vuelve a crear el archivo de bloqueo", n + tipo))
    return res, []


def pip_audit(ruta, raiz, archivos, ejecutar):
    # Solo versiones fijas y sin pip: resolver dependencias ejecutaria codigo de los paquetes.
    res, av = [], []
    for f in archivos:
        fijas, sueltas = [], 0
        for l in f.read_text(encoding="utf-8", errors="replace").splitlines():
            l = l.split("#")[0].strip()
            m = re.fullmatch(r"([A-Za-z0-9][\w.-]*)(?:\[[\w,\s.-]*\])?\s*==\s*([\w.!+-]+)\s*(?:;.*|\\)?", l)
            if m:
                fijas.append(f"{m.group(1)}=={m.group(2)}")
            elif l and not l.startswith("-"):
                sueltas += 1
        if sueltas:
            av.append(f"{f.name}: {sueltas} paquetes sin versión fija, no se pueden comprobar")
        if not fijas:
            continue
        with tempfile.TemporaryDirectory() as tmp:
            lista = Path(tmp, "r.txt")
            lista.write_text("\n".join(dict.fromkeys(fijas)) + "\n", encoding="utf-8")
            d = correr(ejecutar, [ruta, "-r", str(lista), "--no-deps", "--disable-pip", "-f", "json",
                                  "--progress-spinner", "off"], {0, 1})
        for p in d["dependencies"]:
            if p.get("skip_reason"):
                av.append(f"{p['name']}: {p['skip_reason']}")
            elif p.get("vulns"):
                ids = list(dict.fromkeys(next((a for a in v["aliases"] if a.startswith("CVE")), v["id"]) for v in p["vulns"]))
                res.append(("dep-py:" + p["name"], "alta", "dependencias", str(f), 0,
                            f"{p['name']} {p['version']} tiene {len(ids)} fallas conocidas ({', '.join(ids[:2])}{'...' if len(ids) > 2 else ''})",
                            "Sube a la última versión con soporte", p["name"] + p["version"]))
    return res, av


def npm_audit(ruta, raiz, archivos, ejecutar):
    # Copia solo el manifiesto y el bloqueo: un .npmrc ajeno podria enviar tus variables a otro sitio.
    res = []
    for f in archivos:
        if not (f.parent / "package.json").is_file():
            raise RuntimeError("hay un package-lock.json sin package.json")
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(f, tmp); shutil.copy(f.parent / "package.json", tmp)
            r = ejecutar([ruta, "audit", "--json", "--package-lock-only", "--ignore-scripts",
                          "--registry", "https://registry.npmjs.org"], tmp)
        try:
            d = json.loads(r.stdout)
        except ValueError:
            d = {}
        if "vulnerabilities" not in d:
            raise RuntimeError("el registro no respondió")
        for n, x in d["vulnerabilities"].items():
            propias = [v for v in x["via"] if isinstance(v, dict)]
            if not propias:
                continue
            fix = x.get("fixAvailable")
            res.append(("dep-npm:" + n, nivel(x["severity"]), "dependencias", str(f), 0,
                        f"{n} tiene {len(propias)} fallas conocidas ({propias[0]['title']})",
                        f"Instala {fix['name']}@{fix['version']}" if isinstance(fix, dict) else "npm audit fix" if fix
                        else "Sin arreglo publicado: busca reemplazo", n))
    return res, []


def sarif(d):
    """Lee SARIF 2.1, el formato comun: sirve para CodeQL, gosec, Brakeman, Psalm y muchos mas."""
    if not isinstance(d, dict) or not isinstance(d.get("runs"), list):
        raise RuntimeError("no es un archivo SARIF")
    res = []
    for run in d["runs"]:
        dr = (run.get("tool") or {}).get("driver") or {}
        nombre = re.sub(r"[^\w-]+", "-", str(dr.get("name") or "externo")).lower()
        reglas = {r.get("id"): r for r in dr.get("rules") or []}
        for x in run.get("results") or []:
            if x.get("suppressions") or x.get("kind", "fail") != "fail":
                continue
            r = reglas.get(x.get("ruleId")) or {}
            g = nivel(x.get("level") or (r.get("defaultConfiguration") or {}).get("level"))
            try:
                n = float((r.get("properties") or {}).get("security-severity"))
                g = "critica" if n >= 9 else "alta" if n >= 7 else "media" if n >= 4 else "baja"
            except (TypeError, ValueError):
                pass
            f = ((x.get("locations") or [{}])[0].get("physicalLocation")) or {}
            uri = (f.get("artifactLocation") or {}).get("uri") or ""
            res.append((f"{nombre}:{x.get('ruleId')}", g, "codigo", re.sub(r"^file://", "", uri),
                        (f.get("region") or {}).get("startLine") or 0, (x.get("message") or {}).get("text") or "", r.get("helpUri") or "", ""))
    return res
