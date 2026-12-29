# PoC de CSRF

Clic derecho en un request del historial → **PoC de CSRF: Generar PoC de CSRF**.

- Formularios (GET y POST `x-www-form-urlencoded`): genera un `<form>`.
- Lo demás (JSON, etc.): usa `fetch` con `text/plain`, y avisa si el navegador exigiría un preflight.

La página usa la sesión de quien la abre: no incluye cookies ni cabeceras del request. Revisa el body, porque puede llevar un token CSRF u otros datos.
