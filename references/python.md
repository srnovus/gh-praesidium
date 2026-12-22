# Python

- **SQL:** `cur.execute("... WHERE id = %s", (id,))`. Con SQLAlchemy, `text()` con parámetros. En Django, cuidado con `raw`, `extra` y `RawSQL`.
- **Comandos:** `subprocess.run([...], check=True)`, sin `shell=True`.
- **Leer datos:** `json` y `yaml.safe_load`. Nunca `pickle` con datos de afuera. Los modelos de IA en pickle también ejecutan código: usa safetensors.
- **Rutas:** `(base / nombre).resolve()` y comprueba `is_relative_to(base)`.
- **Direcciones web:** lista permitida, límite de tiempo y sin redirecciones automáticas si la dirección viene del usuario.
- **Plantillas:** no uses `render_template_string` con texto del usuario ni `|safe` sin limpiar.
- **Django:** `DEBUG=False`, `ALLOWED_HOSTS`, `SECRET_KEY` por entorno, cookies seguras, `python manage.py check --deploy`.
- **Flask:** sin `debug=True` en producción. Agrega protección CSRF.
- **FastAPI:** permiso con `Depends` en cada router. Modelos de entrada y salida separados, para no devolver campos de más.
- **Azar y contraseñas:** módulo `secrets`, y `argon2-cffi` o `bcrypt`.
- **Paquetes:** versiones fijas y archivo de bloqueo.
