# PHP

- **SQL:** PDO con `prepare` y `execute([...])`, y `ATTR_EMULATE_PREPARES => false`. Los nombres de tabla o columna salen de una lista fija.
- **HTML:** `htmlspecialchars($x, ENT_QUOTES, 'UTF-8')` al imprimir. En Blade `{{ }}`, no `{!! !!}`.
- **Archivos incluidos:** nunca con datos del usuario. Usa una lista de páginas.
- **Subidas:** tipo con `finfo`, nombre nuevo, fuera de `public_html` y sin ejecución de PHP en esa carpeta.
- **Contraseñas:** `password_hash` y `password_verify`. Nunca MD5.
- **Sesión:** `session_regenerate_id(true)` al entrar. Cookies con `httponly`, `secure` y `samesite`.
- **CSRF:** token en cada formulario que cambie algo.
- **Comparar secretos:** `hash_equals`. Para lo demás, `===`.
- **Leer datos:** `json_decode`, no `unserialize`.
- **Azar:** `random_bytes` y `random_int`.
- **cPanel u hosting compartido:** configuración y `.env` fuera de `public_html`, `display_errors` apagado, versión de PHP con soporte, permisos 644 y 755, sin `phpinfo` ni respaldos `.sql` o `.zip` públicos.
- **Laravel:** `APP_DEBUG=false`, `$fillable` bien puesto, Policies en cada acción y cuidado con `DB::raw`.
- **WordPress:** `$wpdb->prepare`, `current_user_can` **y** `check_admin_referer` o `check_ajax_referer`, `esc_html`, `esc_attr`. En la API REST, `permission_callback` real. Pocos plugins y actualizados.
