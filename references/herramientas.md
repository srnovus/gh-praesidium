# Escáneres

Praesidium funciona sin ellos. Cada uno agrega cobertura. **Pide permiso antes de instalar.** No los instales todos: corre `herramientas` y elige según el proyecto.

Lo más fácil: `preparar` elige según el proyecto, muestra la lista y las instala con pipx en versiones probadas.

## Qué instalar

- **Siempre:** Gitleaks (o Betterleaks), OSV-Scanner y Opengrep
- **Python:** Bandit · **Node.js:** njsscan, lockfile-lint · **Móvil:** mobsfscan
- **C y C++:** Flawfinder · **Bash:** ShellCheck
- **Docker:** Hadolint · **Terraform o Kubernetes:** Checkov
- **GitHub Actions:** zizmor · **Skills ajenos:** SkillSpector · **Modelos de IA:** picklescan

## Cómo

| Herramienta | Instalar | Licencia |
|---|---|---|
| Gitleaks | github.com/gitleaks/gitleaks | MIT |
| Opengrep | github.com/opengrep/opengrep | LGPL-2.1 |
| OSV-Scanner | github.com/google/osv-scanner | Apache-2.0 |
| Trivy | github.com/aquasecurity/trivy | Apache-2.0 |
| Betterleaks | `pipx install betterleaks-cli` | MIT |
| detect-secrets | `pipx install detect-secrets` | Apache-2.0 |
| Bandit | `pipx install bandit` | Apache-2.0 |
| Ruff | `pipx install ruff` | MIT |
| njsscan | `pipx install njsscan` | LGPL-3.0 |
| mobsfscan | `pipx install mobsfscan` | LGPL-3.0 |
| Flawfinder | `pipx install flawfinder` | GPL-2.0+ |
| ShellCheck | `pipx install shellcheck-py` | GPL-3.0 |
| Hadolint | `pipx install hadolint-bin` | GPL-3.0 |
| Checkov | `pipx install checkov` | Apache-2.0 |
| zizmor | `pipx install zizmor` | MIT |
| actionlint | `pipx install actionlint-py` | MIT |
| picklescan | `pipx install picklescan` | MIT |
| SkillSpector | `pipx install skillspector` | Apache-2.0 |
| pip-audit | `pipx install pip-audit` | Apache-2.0 |
| lockfile-lint | `npm install -g lockfile-lint` | Apache-2.0 |
| npm audit | viene con Node.js | Artistic-2.0 |

Son programas aparte: Praesidium los llama, no los incluye.

## Seguridad

- Deben quedar en el PATH y **fuera** del proyecto. Si están dentro, se ignoran.
- En servidores de integración, fija la versión. Si descargas un binario, compara su suma SHA-256.
- **Trivy:** la versión 0.69.4 fue maliciosa (CVE-2026-33634, marzo de 2026). Praesidium bloquea de la 0.69.4 a la 0.69.6. Si alguna corrió en un equipo, hay que cambiar las llaves que estaban ahí.
- Los conectores nuevos corren fuera de la carpeta del proyecto, para que no carguen configuración ajena capaz de ejecutar código. `detect-secrets` es la excepción: necesita estar dentro y no carga configuración por su cuenta.

## Internet

`validar` usa internet, salvo con `--sin-red`. En `escanear`, sin `--red` no se usan OSV-Scanner, Trivy, pip-audit, npm audit, SkillSpector ni la revisión de paquetes inventados. Esos envían nombres y versiones de dependencias.

## Otra herramienta

Si exporta SARIF: `escanear --sarif reporte.sarif`. Sirve para CodeQL, gosec, Brakeman, Psalm y muchas más.
