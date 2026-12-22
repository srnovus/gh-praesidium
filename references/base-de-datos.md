# Base de datos

- **Usuario de la app:** solo los permisos que necesita. Ni root ni dueño de las tablas. Otro usuario para migraciones.
- **Red:** sin puerto público. Conexión cifrada.
- **Varias empresas:** `empresa_id` obligatorio en tablas y consultas, y seguridad por fila si el motor la ofrece.
- **Respaldos:** automáticos, cifrados, fuera del servidor y con restauración probada.
- **Datos personales:** cifra lo más delicado, oculta en registros y no uses datos reales en pruebas.
- **Dinero:** decimales exactos o centavos enteros, transacciones, y movimientos que se anulan con otro movimiento, no se borran.
- **Repetidos:** restricción UNIQUE para referencias de pago y facturas.

## Supabase y PostgreSQL
- Seguridad por fila activa en **todas** las tablas expuestas, con políticas para leer, crear, cambiar y borrar.
- `using (true)` deja pasar a todos. Compara con `auth.uid()`. En `update` pon también `with check`.
- `service_role` se salta todo: solo en el servidor. La llave `anon` es pública por diseño.
- No decidas permisos con `user_metadata`, porque el usuario lo puede cambiar. Usa `app_metadata` o una tabla.
- Vistas con `security_invoker = true`. Funciones `security definer` con `set search_path = ''`.
- Revisa también las políticas de Storage.

## Firebase
- Nada de `if true`. Exige `request.auth != null` **y** que el dato sea suyo.
- Valida campos y tipos con `request.resource.data`. Prueba las reglas con el emulador y activa App Check.

## MySQL
- Usuario por aplicación limitado por host, sin `FILE` ni `SUPER`, y `utf8mb4`.

## MongoDB y Redis
- Con autenticación y sin salir a internet. En MongoDB, rechaza objetos donde esperas texto.
