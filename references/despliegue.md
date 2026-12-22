# Despliegue

## Servidor
- Entrada por llave SSH, sin root ni contraseña. Firewall con solo lo necesario.
- Actualizaciones automáticas de seguridad. La app corre con un usuario sin privilegios.
- Panel de administración detrás de VPN o con segundo factor.

## Web
- HTTPS en todo, con HSTS cuando ya sea estable.
- Cabeceras: `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy` y `frame-ancestors`.
- CORS con tus dominios exactos. Nunca devuelvas el origen recibido junto con credenciales.
- Sin `.git`, `.env`, mapas de código ni respaldos accesibles desde la web.

## Docker
- Versión fija, usuario sin privilegios, construcción por etapas y `.dockerignore` con `.env` y `.git`.
- Sin `privileged` ni el socket de Docker. Docker publica puertos saltándose UFW: usa `127.0.0.1:puerto`.
- Los secretos se pasan al ejecutar. En `ENV` o `ARG` quedan guardados en la imagen.

## GitHub Actions
- Acciones de terceros fijadas al SHA completo. `permissions: contents: read` por defecto.
- Nada de `${{ github.event... }}` dentro de `run`. Pásalo por `env`.
- Evita `pull_request_target` con código del PR. OIDC en vez de llaves permanentes.

## Antes de publicar
- [ ] `escanear --todo` sin críticas ni altas pendientes
- [ ] Permisos probados con dos usuarios distintos
- [ ] Depuración apagada y contraseñas de fábrica cambiadas
- [ ] Respaldo restaurado al menos una vez
- [ ] Alertas de errores, caídas y gasto
- [ ] Alguien sabe qué hacer si algo falla

## Prueba con la app corriendo
Solo en sistemas propios o con permiso escrito, y en ambiente de pruebas. ZAP en modo *baseline* no ataca, solo observa. El escaneo activo puede borrar o crear datos.
