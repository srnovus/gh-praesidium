# JavaScript y TypeScript

- **SQL:** `db.query('... WHERE id = $1', [id])`. En Prisma evita `$queryRawUnsafe`. El `$queryRaw` con plantilla sí usa parámetros.
- **NoSQL:** valida que el campo sea texto. Un objeto como `{"$ne": null}` se salta el filtro.
- **HTML:** React, Vue y Svelte escapan solos. El riesgo está en `dangerouslySetInnerHTML`, `v-html`, `{@html}` y enlaces `javascript:`.
- **Comandos:** `execFile(cmd, [args])`, no `exec`.
- **Validar:** esquema (zod u otro) en cada ruta. Los tipos de TypeScript no validan nada al ejecutar.
- **Guardar:** no pases `req.body` completo a la base de datos. Elige los campos.
- **Objetos:** cuidado al mezclar datos del usuario con `__proto__` o `constructor`.
- **Express:** `helmet`, límite de tamaño del cuerpo, límite de peticiones y `trust proxy` bien puesto.
- **Next.js:** cada Server Action y cada ruta comprueba sesión y permiso por su cuenta. No dependas solo del middleware. `NEXT_PUBLIC_` llega al navegador. Marca con `server-only` lo que tenga secretos.
- **React Native y Expo:** todo lo que va dentro de la app se puede extraer. Guarda la sesión en SecureStore.
- **Azar:** `crypto.randomBytes` o `crypto.randomUUID`.
- **Paquetes:** archivo de bloqueo en Git y `npm ci`. Desconfía de scripts `postinstall`.
