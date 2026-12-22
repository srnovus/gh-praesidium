<div align="center">

# Praesidium

**Revisa la seguridad del software que creas con IA.**<br>
Cualquier lenguaje, en español y gastando pocos tokens.

[![Pruebas](https://github.com/srnovus/gh-praesidium/actions/workflows/pruebas.yml/badge.svg)](https://github.com/srnovus/gh-praesidium/actions/workflows/pruebas.yml)
[![Licencia: AGPL v3](https://img.shields.io/badge/licencia-AGPL_v3-blue)](LICENSE)
[![Invítame un café](https://img.shields.io/badge/inv%C3%ADtame-un_caf%C3%A9-orange)](https://app.recurrente.com/s/srnovus/pagar)

Un proyecto de [Sushell](https://sushell.com)

</div>

---

Praesidium junta 21 herramientas de seguridad en un solo comando. Corren en tu computadora o en GitHub, y te dicen qué corregir en una lista corta. **Es totalmente gratis.**

## Empieza en un minuto

Necesitas [GitHub CLI](https://cli.github.com) y Python 3.9 o más nuevo.

```bash
gh extension install srnovus/gh-praesidium
gh praesidium preparar    # instala lo que necesita tu proyecto, si aceptas
gh praesidium validar     # revisa todo y dice si pasa
```

`preparar` usa [pipx](https://pipx.pypa.io). Si no lo tienes, te dice cómo instalarlo.

Así se ve un resultado:

```text
P3f1a9c2 CRITICA src/pagos.js:14 Llave real de Stripe en el código
P77b0e41 ALTA src/buscar.js:31 Consulta SQL armada con datos sueltos (+2 iguales)

RESULTADO: NO PASA. Hay 4 hallazgos de gravedad alta o peor.
```

## Tres formas de usarlo

### 1. Como último paso antes de publicar

`gh praesidium validar` no usa IA ni tokens. Termina con uno de estos resultados:

| Resultado | Qué significa | Código |
|---|---|---|
| **PASA** | Las herramientas no encontraron nada crítico ni alto | 0 |
| **NO PASA** | Hay algo crítico o alto por corregir | 1 |
| **INCOMPLETO** | No apareció nada grave, pero faltó revisar algo | 2 |

### 2. En GitHub Actions

```bash
gh praesidium actions
```

Crea `.github/workflows/praesidium.yml`. Al subirlo, GitHub valida cada push y pull request en sus servidores, y marca la línea exacta de cada falla. Para que nada se publique sin pasar, agrega esto a tu trabajo de despliegue, dentro del mismo workflow:

```yaml
  publicar:
    needs: validar
```

Si algo quedó sin revisar, avisa pero no falla. Para que falle, usa `gh praesidium actions --estricto`. En un repositorio público, los resultados también son públicos.

### 3. Junto a tu IA

```bash
gh praesidium instalar            # en este proyecto
gh praesidium instalar --global   # en todos
```

Funciona con las IA que leen el formato `SKILL.md`, como Claude Code y Antigravity. Abre una conversación nueva y pide: *revisa la seguridad de este proyecto*. La IA recibe solo un resumen y puede ayudarte a **diseñar** antes de programar, **construir** con reglas seguras, **auditar** lo que ya existe y actuar en una **emergencia**, como una llave filtrada.

## Qué revisa

Trae 48 reglas propias por texto y 5 de flujo de datos, así que funciona aunque no instales nada más. Si tienes estas herramientas, las usa y une sus resultados sin repetirlos:

| Área | Herramientas |
|---|---|
| Llaves y contraseñas | Gitleaks, Betterleaks, detect-secrets |
| Código en varios lenguajes | Opengrep o Semgrep |
| Python | Bandit, Ruff |
| Node.js | njsscan |
| Android y iOS | mobsfscan |
| C y C++ | Flawfinder |
| Bash | ShellCheck |
| Docker | Hadolint, Checkov, Trivy |
| Terraform y Kubernetes | Checkov, Trivy |
| GitHub Actions | zizmor, actionlint |
| Dependencias | OSV-Scanner, pip-audit, npm audit, lockfile-lint, Trivy |
| Skills y modelos de IA | SkillSpector, picklescan |

¿Usas otra? Con `--sarif reporte.sarif` acepta cualquier herramienta que exporte ese formato, como CodeQL, gosec, Brakeman o Psalm.

<details>
<summary><b>Todos los comandos</b></summary>

<br>

| Comando | Para qué |
|---|---|
| `gh praesidium` | Revisa lo que cambió |
| `gh praesidium escanear --todo` | Revisa todo el proyecto |
| `gh praesidium escanear --base main` | Compara tu rama contra `main` |
| `gh praesidium escanear --todo --red` | Suma las revisiones que usan internet |
| `gh praesidium ver ID` | Detalle de un hallazgo |
| `gh praesidium verificar ID` | Confirma si un arreglo funcionó |
| `gh praesidium ignorar ID --motivo "..."` | Oculta una falsa alarma |
| `gh praesidium validar` | Corre todo y dice si pasa |
| `gh praesidium preparar` | Instala lo que necesita tu proyecto |
| `gh praesidium actions` | Lo activa en GitHub Actions |
| `gh praesidium automatico` | Revisa cada `git commit` y detiene los que traigan algo crítico |
| `gh praesidium instalar` | Lo agrega como skill a tu IA |
| `gh praesidium herramientas` | Muestra qué herramientas tienes |
| `gh praesidium sbom` | Inventario de componentes, con Trivy |

¿Sin GitHub CLI? Instálalo como comando normal y escribe `praesidium` en vez de `gh praesidium`:

```bash
pipx install git+https://github.com/srnovus/gh-praesidium
```

</details>

## Por qué nace

Hoy cualquiera puede crear un programa con ayuda de una IA. El problema es que la IA suele entregar algo que *funciona*, y que funcione no significa que sea seguro: llaves escritas en el código, bases de datos abiertas, usuarios que pueden ver datos de otros o paquetes que ni siquiera existen.

Las herramientas para encontrar esas fallas ya existen, pero son muchas, cada una responde a su manera, y darle todos esos reportes a una IA gasta los tokens que necesitas para programar.

Praesidium nace para juntarlas en un solo lugar: que sirva con cualquier lenguaje y cualquier IA, que hable en español claro y que gaste lo menos posible.

## Qué significa

*Praesidium* es una palabra en latín. En español significa **protección, defensa o guarnición**: el grupo que se queda cuidando un lugar. Eso hace con tu código.

## Privacidad

- `escanear` y `automatico` no consultan internet, salvo que agregues `--red`.
- `validar` sí lo usa, para revisar dependencias. Con `--sin-red` lo apagas, pero el resultado puede quedar incompleto.
- Lo que se envía son nombres y versiones de tus dependencias, no tu código.
- Las llaves que encuentra salen tapadas. Los resultados quedan en `.praesidium/`, que Git ignora.

## Límites

- Reduce riesgos, pero **no garantiza que tu software sea seguro** ni reemplaza una auditoría. Ninguna herramienta revisa bien permisos, login ni la lógica de tu negocio.
- Puede dar falsas alarmas. Si ves una, [cuéntame](https://github.com/srnovus/gh-praesidium/issues).
- JavaScript, Python y PHP tienen más cobertura. En los demás lenguajes hay reglas básicas y guías.
- Con Composer y algunos otros gestores, instala OSV-Scanner a mano. Sin él, `validar` dará INCOMPLETO.
- Se prueba en Linux con cada cambio. La versión 0.5 también pasó en macOS. En Windows no se ha probado.
- Gitleaks, OSV-Scanner y Trivy se probaron con respuestas simuladas, y Opengrep con Semgrep. Las demás, con los programas reales.
- Revisores de skills como SkillSpector lo marcan como riesgoso, porque ejecuta otros programas y contiene los patrones de ataque que busca. No me creas a ciegas: el código está aquí para leerlo.

## Apoya el proyecto

Praesidium es totalmente gratis. Si te ayudó a encontrar una falla, puedes [invitarme un café](https://app.recurrente.com/s/srnovus/pagar), dejar una estrella o reportar una falsa alarma.

Más adelante habrá una versión comercial con servicios adicionales para sostener el proyecto. Lo que ya se publicó con licencia AGPL seguirá disponible con esa licencia.

## Licencia

Copyright (C) 2026 Bryan Javier Ramos Caceres

Software libre bajo la [GNU AGPL v3](LICENSE) o cualquier versión posterior. Puedes usarlo, estudiarlo, cambiarlo y compartirlo. Si distribuyes una versión modificada, o la ofreces como servicio por internet, debes dar su código con esta misma licencia. Se entrega sin garantía.

Revisar tu proyecto con Praesidium no cambia la licencia de tu código. La licencia cubre el código, no los nombres ni los logos de Praesidium y Sushell.
