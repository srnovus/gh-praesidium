# Cualquier otro lenguaje

Busca el equivalente de cada punto en el lenguaje del proyecto:

1. Consultas a la base de datos con parámetros
2. Comandos del sistema con lista de argumentos y sin shell
3. HTML escapado al imprimir
4. Rutas de archivo que no salen de su carpeta
5. Lectura de datos que no crea objetos arbitrarios
6. XML sin entidades externas
7. HTTPS con verificación activa
8. Azar criptográfico para tokens
9. argon2id o bcrypt para contraseñas
10. Límites de tamaño y tiempo
11. Archivo de bloqueo de dependencias

## Puntos propios

- **Go:** `database/sql` con parámetros, `html/template` y no `text/template`, `crypto/rand`, tiempos límite en `http.Server`, `govulncheck ./...`.
- **Java y Kotlin:** `PreparedStatement`, sin `ObjectInputStream` con datos ajenos, `SecureRandom`, seguridad por método en Spring y Actuator cerrado.
- **C#:** EF Core sin `FromSqlRaw` con texto unido, sin `BinaryFormatter`, `[Authorize]` por defecto, DTO de entrada.
- **Ruby:** `where("x = ?", v)`, `strong parameters`, sin `Marshal.load`, `brakeman`.
- **Rust:** revisa cada `unsafe`, desbordes en `release`, `cargo audit`.
- **C y C++:** tamaños de búfer, `snprintf`, liberación de memoria, ASan y UBSan en pruebas.
- **Swift, Dart y Android:** sin secretos dentro de la app, sesión en Keychain o Keystore, HTTPS obligatorio, enlaces profundos validados.
- **Bash:** `set -euo pipefail`, variables entre comillas, sin `eval`.
