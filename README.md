# API Gateway

[![CI](https://github.com/Home-Rent-Solution/API-Gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/Home-Rent-Solution/API-Gateway/actions/workflows/ci.yml)

**Puerta de entrada única** de [Home Rent Solution](https://github.com/Home-Rent-Solution), con Spring Cloud Gateway. El [frontend](https://github.com/HomeRentSolutionII/homerentsolution-web) solo habla con el gateway (`http://localhost:8090`), y el gateway **valida el JWT**, **revisa los permisos de cada rol** y enruta la petición al microservicio que corresponde, a través de Eureka.

## Qué hace

1. **Valida el token** de acceso (firma y vigencia) con la misma clave que usa MS-Usuarios para firmarlo. Rechaza el token de renovación.
2. **Revisa el permiso** según el rol del token (`ADMIN`, `ANFITRION` o `INQUILINO`).
3. **Avisa al microservicio quién hace la petición**, con las cabeceras `X-Usuario-Correo` y `X-Usuario-Rol`. Antes borra las que vengan del cliente, para que nadie pueda hacerse pasar por otro usuario.
4. **Enruta** con balanceo de carga (`lb://nombre-del-servicio`).
5. Permite **CORS** desde el frontend (`http://localhost:5173`) y junta el **Swagger** de todos los servicios.

Si falta el token o no es válido responde **401**, y si el rol no tiene permiso, **403**, con el motivo en `{"status": 403, "mensaje": "..."}`.

## Permisos

**Sin iniciar sesión:** login, registro y renovación del token; ver propiedades; ver las reseñas de una propiedad; ver los planes de seguro; calcular un precio; enviar el formulario de contacto; y el retorno de Webpay.

**Con sesión:**

| Rol | Puede |
|---|---|
| Inquilino | Crear y ver sus reservas, publicar reseñas, contratar y ver sus seguros, pagar con Webpay y ver Mis mensajes |
| Anfitrión | Ver las reservas |
| Administrador | Todo |

Cualquier ruta que no esté en esta lista queda **solo para el administrador**. Las reglas están en `FiltroJwt` y cada una tiene su prueba.

## Rutas

| Ruta | Microservicio |
|---|---|
| `/api/v1/auth/**`, `/api/v1/usuarios/**` | MS-Usuarios |
| `/api/v1/propiedades/**` | MS-Propiedades |
| `/api/v1/anfitriones/**` | MS-Anfitriones |
| `/api/v1/inquilinos/**` | MS-Inquilinos |
| `/api/v1/reservas/**` | MS-Reservas |
| `/api/v1/pagos/**`, `/api/v2/pagos/**` | MS-Pagos |
| `/api/v1/limpiezas/**`, `/api/v2/limpiezas/**` | MS-Limpieza |
| `/api/v1/mensajes/**`, `/api/v1/contacto/**` | MS-Mensajería |
| `/api/v1/precios/**` | MS-Precios |
| `/api/v1/seguros/**`, `/api/v2/seguros/**` | MS-Seguros |
| `/api/v1/comentarios/**` | MS-Comentarios |

## Cómo levantarlo

Requisitos: **Java 25** y Eureka encendido.

```powershell
cd apigateway
```

```powershell
.\mvnw.cmd spring-boot:run
```

- Puerto: **8090**.
- Swagger de todos los servicios: http://localhost:8090/swagger-ui.html.
- La clave del JWT se lee de la variable `JWT_SECRETO` (en desarrollo usa una por defecto). Debe ser la misma en MS-Usuarios.
- Para el sistema completo, ver el repo [Infraestructura](https://github.com/Home-Rent-Solution/Infraestructura).

## Pruebas

```powershell
.\mvnw.cmd test
```

21 pruebas: 20 del filtro de seguridad (rutas públicas, token inválido o vencido, token de renovación y los permisos de cada rol) y 1 de arranque. Se ejecutan solas en cada push con GitHub Actions.

## Tecnologías

Java 25 · Spring Boot 4.0.6 · Spring Cloud Gateway (WebFlux) · Spring Cloud 2025.1.1 · Eureka Client · JJWT · springdoc-openapi (Swagger) · JUnit 5 · Reactor Test