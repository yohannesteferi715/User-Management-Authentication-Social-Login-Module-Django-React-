# User Management, Authentication & Social Login Module (Django + React)

A production-ready, pluggable **Identity, Authentication, Social OAuth2, Password Recovery & User Management Module** built for **Django 5 / Django REST Framework** backends and **React 18 + TypeScript + Redux Toolkit (RTK Query) + Tailwind CSS** frontends. Engineered around **HttpOnly JWT cookies** (`SimpleJWT`), token rotation with blacklist revocation, **Google OAuth2** social authentication (`django-allauth` + `dj-rest-auth`), self-service customer password resets, and a role-based staff/customer management console.

---

## Key Capabilities

### 1. Email-First Custom User Model & Role Architecture
- **`CustomUser` (`backend/accounts/models.py`)**: Replaces username-based authentication with normalized `email` (`USERNAME_FIELD = "email"`), `full_name`, `is_active`, `is_staff`, and `PermissionsMixin`.
- **Django Admin (`CustomUserAdmin`)**: Configured list displays, filters, search, and fieldsets for active, staff, and superuser roles.

### 2. HttpOnly Cookie JWT Sessions & Automatic Refresh
- **`CookieJWTAuthentication` (`backend/accounts/auth.py`)**: Authenticates requests from `HttpOnly`, `SameSite=Lax` `access_token` cookies while safely ignoring cleared/empty cookies.
- **Session Lifecycle**:
  - `15`-minute `access_token` and `7`-day rotating `refresh_token` (`ROTATE_REFRESH_TOKENS=True`, `BLACKLIST_AFTER_ROTATION=True`).
  - Automatic cookie cleanup + refresh-token blacklisting on logout.
- **Frontend Auth Bootstrap & Reauth Mutex**:
  - [`useAuthBootstrap.ts`](frontend/src/hooks/useAuthBootstrap.ts) hydrates session state on load (`current_user` $\rightarrow$ fallback `/accounts/refresh_token/`) with an 8-second fail-safe timeout.
  - [`baseApi.ts`](frontend/src/services/baseApi.ts) intercepts `401` responses with a shared single-flight refresh promise and skips refresh loops on authentication endpoints (`AUTH_NO_REFRESH_PATHS`).

### 3. Google OAuth2 Social Login & Safe Account Linking
- **`GoogleLogin` (`backend/accounts/api/oauth_views.py`)**: Accepts Google OAuth2 authorization codes (`code`), access tokens, or ID tokens, exchanges credentials, updates `last_login`, and issues matching `HttpOnly` JWT cookies. Supports `mock: true` mode in development when `VITE_GOOGLE_CLIENT_ID` is unconfigured.
- **`CustomSocialAccountAdapter` (`backend/accounts/adapter.py`)**: Ensures verified Google email logins automatically mark `EmailAddress.verified = True` (preventing existing local passwords from being wiped), links verified existing accounts securely, and backfills missing `full_name` fields from Google profile metadata.
- **Frontend Flow**: [`GoogleLoginButton.tsx`](frontend/src/components/auth/GoogleLoginButton.tsx) + [`OAuthCallbackPage.tsx`](frontend/src/pages/OAuthCallbackPage.tsx) with safe internal `?redirect=` sanitization and graceful error recovery.

### 4. Self-Service Customer Password Reset
- **Non-Staff Customer Scope**: Restricted strictly to active non-staff customer accounts (`is_active=True`, `is_staff=False`, `is_superuser=False`). Staff and superuser resets must be performed by an administrator.
- **Security Controls**:
  - Single-use HMAC tokens via Django's `default_token_generator` and URL-safe base64 user identifiers (`uid`).
  - Uses `settings.FRONTEND_URL` (never request `Host`/`Origin` headers) to construct reset links (`<FRONTEND_URL>/reset-password?uid=...&token=...`).
  - Neutral `200 OK` responses on reset requests to avoid email/role enumeration.
  - Per-endpoint `ScopedRateThrottle` (`password_reset`, default `20/min`).
  - Runs Django's `AUTH_PASSWORD_VALIDATORS`, invalidates existing `OutstandingToken` records in `BlacklistedToken` upon completion, and clears auth cookies.
- **Frontend UI**: [`ForgotPasswordPage.tsx`](frontend/src/pages/ForgotPasswordPage.tsx) and [`ResetPasswordPage.tsx`](frontend/src/pages/ResetPasswordPage.tsx) with upfront token validation, server field error mapping via [`apiErrors.ts`](frontend/src/utils/apiErrors.ts), and redirect back to [`LoginPage.tsx`](frontend/src/pages/LoginPage.tsx) with status banner feedback.

### 5. Role-Based Route Guards & Admin User Management
- **Frontend Route Guards**:
  - [`ProtectedRoute.tsx`](frontend/src/components/auth/ProtectedRoute.tsx): Protects authenticated customer routes (`/account`, etc.) while preserving intended return path.
  - [`GuestOnlyRoute.tsx`](frontend/src/components/auth/GuestOnlyRoute.tsx): Keeps signed-in users out of `/login`, `/register`, `/forgot-password`, and `/reset-password`.
  - [`AdminProtectedRoute.tsx`](frontend/src/components/admin/AdminProtectedRoute.tsx): Enforces `is_staff` / `is_superuser` authorization for admin panels and redirects guests to `/admin/login`.
- **Admin Portal Views (`AdminLoginPage.tsx` & `AdminUsersPage.tsx`)**: Dedicated staff authentication screen, searchable/filterable user directory, role & activation toggles (`is_active`, `is_staff`, `is_superuser` restricted to superusers, self-demotion guard), staff onboarding form, and optional customer activity detail modal.

---

## Module Structure

```
.
├── .env.example
├── .gitignore
├── README.md
├── backend/
│   ├── requirements.txt
│   └── accounts/
│       ├── __init__.py
│       ├── adapter.py                     # CustomSocialAccountAdapter (Google account linking)
│       ├── admin.py                       # CustomUserAdmin configuration
│       ├── apps.py                        # Django AppConfig
│       ├── auth.py                        # CookieJWTAuthentication class
│       ├── models.py                      # CustomUser & CustomUserManager
│       ├── tests.py                       # OAuth, registration, admin user & password reset tests
│       ├── migrations/
│       │   ├── __init__.py
│       │   └── 0001_initial.py
│       └── api/
│           ├── __init__.py
│           ├── oauth_views.py             # GoogleLogin, OAuthSuccessView, OAuthCurrentUserView
│           ├── serializers.py             # Registration & password reset serializers
│           ├── urls.py                    # /api/accounts/* routes
│           └── views.py                   # Login, Register, Logout, Refresh, CurrentUser, Reset & Admin views
└── frontend/
    └── src/
        ├── components/
        │   ├── admin/
        │   │   ├── AdminProtectedRoute.tsx
        │   │   └── __tests__/AdminProtectedRoute.test.tsx
        │   └── auth/
        │       ├── GoogleLoginButton.tsx
        │       ├── GuestOnlyRoute.tsx
        │       ├── ProtectedRoute.tsx
        │       └── __tests__/
        │           ├── GoogleLoginButton.test.tsx
        │           └── ProtectedRoute.test.tsx
        ├── hooks/
        │   └── useAuthBootstrap.ts
        ├── pages/
        │   ├── AccountPage.tsx
        │   ├── ForgotPasswordPage.tsx
        │   ├── LoginPage.tsx
        │   ├── OAuthCallbackPage.tsx
        │   ├── RegisterPage.tsx
        │   ├── ResetPasswordPage.tsx
        │   ├── admin/
        │   │   ├── AdminLoginPage.tsx
        │   │   └── AdminUsersPage.tsx
        │   └── __tests__/
        │       ├── AccountPage.test.tsx
        │       ├── ForgotPasswordPage.test.tsx
        │       ├── LoginPage.test.tsx
        │       ├── OAuthCallbackPage.test.tsx
        │       ├── RegisterPage.test.tsx
        │       └── ResetPasswordPage.test.tsx
        ├── services/
        │   ├── authApi.ts
        │   └── baseApi.ts
        ├── store/
        │   └── slices/
        │       ├── authSlice.ts
        │       └── __tests__/authSlice.test.ts
        ├── types/
        │   └── auth.ts
        └── utils/
            └── apiErrors.ts
```

---

## Quick Start & Host Integration Guide

### Backend Setup (Django 5 + DRF)

1. **Install Python dependencies**:
   ```bash
   pip install -r backend/requirements.txt
   ```

2. **Add the Django app to your project**:
   - Place `backend/accounts/` into your Django project (e.g., `project_apps/accounts/` or top-level `accounts/`).
   - If placed at top-level `accounts/`, update `AccountsConfig.name = "accounts"` in `accounts/apps.py` and replace `project_apps.accounts` imports accordingly.

3. **Configure `settings.py`**:
   ```python
   from datetime import timedelta
   from decouple import config

   INSTALLED_APPS = [
       # ... Django core apps & django.contrib.sites ...
       "django.contrib.sites",
       "rest_framework",
       "rest_framework.authtoken",
       "rest_framework_simplejwt.token_blacklist",
       "allauth",
       "allauth.account",
       "allauth.socialaccount",
       "allauth.socialaccount.providers.google",
       "dj_rest_auth",
       "dj_rest_auth.registration",
       "project_apps.accounts",  # or "accounts"
   ]

   SITE_ID = 2  # Ensure matching django.contrib.sites.models.Site row exists
   AUTH_USER_MODEL = "accounts.CustomUser"

   AUTHENTICATION_BACKENDS = (
       "django.contrib.auth.backends.ModelBackend",
       "allauth.account.auth_backends.AuthenticationBackend",
   )

   REST_FRAMEWORK = {
       "DEFAULT_AUTHENTICATION_CLASSES": (
           "project_apps.accounts.auth.CookieJWTAuthentication",
       ),
       "DEFAULT_THROTTLE_RATES": {
           "password_reset": config("PASSWORD_RESET_RATE_LIMIT", default="20/min"),
       },
   }

   SIMPLE_JWT = {
       "ACCESS_TOKEN_LIFETIME": timedelta(minutes=15),
       "REFRESH_TOKEN_LIFETIME": timedelta(days=7),
       "ROTATE_REFRESH_TOKENS": True,
       "BLACKLIST_AFTER_ROTATION": True,
   }

   ACCOUNT_LOGIN_METHODS = {"email"}
   ACCOUNT_SIGNUP_FIELDS = ["email*", "password1*", "password2*"]
   ACCOUNT_EMAIL_VERIFICATION = "optional"
   ACCOUNT_USER_MODEL_USERNAME_FIELD = None

   SOCIALACCOUNT_PROVIDERS = {
       "google": {
           "APP": {
               "client_id": config("GOOGLE_CLIENT_ID", default=""),
               "secret": config("GOOGLE_CLIENT_SECRET", default=""),
               "key": "",
           },
           "SCOPE": ["profile", "email"],
           "AUTH_PARAMS": {"access_type": "online"},
           "EMAIL_AUTHENTICATION": True,
       }
   }
   SOCIALACCOUNT_EMAIL_AUTHENTICATION = True
   SOCIALACCOUNT_EMAIL_AUTHENTICATION_AUTO_CONNECT = True
   SOCIALACCOUNT_ADAPTER = "project_apps.accounts.adapter.CustomSocialAccountAdapter"
   GOOGLE_OAUTH_CALLBACK_URL = config(
       "GOOGLE_OAUTH_CALLBACK_URL",
       default="http://localhost:3000/oauth/callback",
   )

   REST_AUTH = {
       "TOKEN_MODEL": None,
       "USE_JWT": True,
   }

   # Password Reset & Email Delivery
   FRONTEND_URL = config("FRONTEND_URL", default="http://localhost:3000").rstrip("/")
   PASSWORD_RESET_TIMEOUT = config("PASSWORD_RESET_TIMEOUT", default=3600, cast=int)
   EMAIL_HOST = config("EMAIL_HOST", default="")
   EMAIL_PORT = config("EMAIL_PORT", default=587, cast=int)
   EMAIL_HOST_USER = config("EMAIL_HOST_USER", default="")
   EMAIL_HOST_PASSWORD = config("EMAIL_HOST_PASSWORD", default="")
   EMAIL_USE_TLS = config("EMAIL_USE_TLS", default=True, cast=bool)
   EMAIL_USE_SSL = config("EMAIL_USE_SSL", default=False, cast=bool)
   DEFAULT_FROM_EMAIL = config("DEFAULT_FROM_EMAIL", default="Support <noreply@example.com>")
   EMAIL_BACKEND = config(
       "EMAIL_BACKEND",
       default=(
           "django.core.mail.backends.smtp.EmailBackend"
           if EMAIL_HOST
           else "django.core.mail.backends.console.EmailBackend"
       ),
   )
   ```

4. **Mount URLs & run migrations**:
   ```python
   # root urls.py
   urlpatterns = [
       path("api/accounts/", include("project_apps.accounts.api.urls")),
   ]
   ```
   ```bash
   python manage.py migrate
   python manage.py createsuperuser
   ```

5. **Host Activity Integration Note (`views.py`)**:
   - `_build_user_activity_map()` and `AdminUserActivityDetailView` optionally query `Order`, `ProductReview`, and `CartItem` models (`project_apps.orders`, `project_apps.products`, `project_apps.cart`) to compute customer spend, order counts, review counts, and active cart counts. If deploying into a non-commerce project without those apps, simplify `_build_user_activity_map()` to return `_empty_user_activity()`.

---

### Frontend Setup (React 18 + TypeScript + Redux Toolkit)

1. **Place the `frontend/src/` files** into your Vite/React TypeScript project (`@/` mapped to `src/`).

2. **Wire Redux Store & Session Bootstrap**:
   - Mount `auth: authReducer` and `[baseApi.reducerPath]: baseApi.reducer` + `baseApi.middleware` in your Redux store.
   - Call `useAuthBootstrap()` once in your root layout/shell component to hydrate `auth` state on initial page load.

3. **Register Routes (`react-router-dom` v6)**:
   | Route | Component | Access Guard |
   |---|---|---|
   | `/login` | `LoginPage` | `GuestOnlyRoute` |
   | `/register` | `RegisterPage` | `GuestOnlyRoute` |
   | `/forgot-password` | `ForgotPasswordPage` | `GuestOnlyRoute` |
   | `/reset-password` | `ResetPasswordPage` | `GuestOnlyRoute` |
   | `/oauth/callback` | `OAuthCallbackPage` | Public |
   | `/account` | `AccountPage` | `ProtectedRoute` |
   | `/admin/login` | `AdminLoginPage` | Public (auto-redirects authenticated staff) |
   | `/admin/users` | `AdminUsersPage` | `AdminProtectedRoute` |

4. **Expected Host UI & Helper Imports**:
   - Typed Redux hooks: `@/store/hooks` (`useAppDispatch`, `useAppSelector`) and store `RootState`.
   - UI primitives: `@/components/ui/Alert`, `Button`, `Card`, `Input`, `LoadingSpinner`.
   - Optional host-specific modules referenced by [`AccountPage.tsx`](frontend/src/pages/AccountPage.tsx), [`AdminUsersPage.tsx`](frontend/src/pages/admin/AdminUsersPage.tsx), and [`AdminLoginPage.tsx`](frontend/src/pages/admin/AdminLoginPage.tsx):
     - `@/services/adminApi` (`useGetAdminUsersQuery`, `useCreateStaffMemberMutation`, `useUpdateUserRoleMutation`, `useGetCustomerActivityQuery`) and `@/types/admin` (`AdminUser`) for admin user management hooks.
     - `@/services/ordersApi`, `@/components/orders/OrderStatusBadge`, `@/utils/currency` (`formatCurrency`) for recent order previews & spend totals.
     - `@/components/layout/Navbar` (`EthiopianFlag` logo badge in `AdminLoginPage`).

---

## REST API Endpoints (`/api/accounts/`)

| Method | Endpoint | Access / Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/accounts/register/` | `AllowAny` | Create normal user account and set `HttpOnly` JWT cookies |
| `POST` | `/api/accounts/login/` | `AllowAny` (`authentication_classes = []`) | Authenticate user credentials and set `HttpOnly` JWT cookies |
| `POST` | `/api/accounts/logout/` | `AllowAny` | Blacklist `refresh_token` and delete auth cookies |
| `POST` | `/api/accounts/refresh_token/` | Cookie `refresh_token` | Issue rotated access/refresh JWT cookies |
| `GET` | `/api/accounts/current_user/` | `IsAuthenticated` | Return `{ email, full_name, is_staff, is_superuser }` |
| `POST` | `/api/accounts/password-reset/` | `AllowAny` (`password_reset` throttle) | Request password reset email for active non-staff users (neutral `200`) |
| `POST` | `/api/accounts/password-reset/validate/` | `AllowAny` | Validate `uid` + single-use `token` before displaying form |
| `POST` | `/api/accounts/password-reset/confirm/` | `AllowAny` | Validate password rules, update password, revoke refresh tokens & clear cookies |
| `POST` | `/api/accounts/google-login/` | `AllowAny` | Google OAuth2 code/token login (or dev `mock: true`) setting JWT cookies |
| `POST` | `/api/accounts/oauth-success/` | `AllowAny` | Issue JWT cookies for OAuth session |
| `GET` | `/api/accounts/oauth-current-user/` | `IsAuthenticated` | Return authenticated OAuth user `{ email, full_name }` |
| `GET` | `/api/accounts/admin/users/` | Staff (`is_staff`) | Search, filter (`role`, `status`, `activity`), and sort user directory |
| `POST` | `/api/accounts/admin/staff/` | Staff (`is_staff`) | Create staff or superuser accounts (superuser required to grant superuser) |
| `PATCH` | `/api/accounts/admin/users/<id>/` | Staff (`is_staff`) | Update `is_active`, `is_staff`, `is_superuser`, or `full_name` |
| `GET` | `/api/accounts/admin/users/<id>/activity/` | Staff (`is_staff`) | Detailed user activity statistics & recent order summary |
| `*` | `/api/accounts/dj-rest-auth/*` | Built-in `dj-rest-auth` | Standard `dj-rest-auth` & registration URL routes |

---

## Environment Configuration (`.env.example`)

| Variable | Default | Description |
|---|---|---|
| `DATABASE_URL` | — | PostgreSQL connection string |
| `FRONTEND_URL` | `http://localhost:3000` | Base frontend URL used to build password reset links |
| `GOOGLE_CLIENT_ID` | Demo placeholder | Google OAuth 2.0 Web Client ID |
| `GOOGLE_CLIENT_SECRET` | Demo placeholder | Google OAuth 2.0 Client Secret |
| `GOOGLE_OAUTH_CALLBACK_URL` | `http://localhost:3000/oauth/callback` | Authorized Google OAuth redirect URI |
| `PASSWORD_RESET_TIMEOUT` | `3600` | Token validity window in seconds |
| `PASSWORD_RESET_RATE_LIMIT` | `20/min` | DRF throttle limit for reset requests |
| `EMAIL_HOST` | `""` | SMTP host (when empty, uses Django console email backend) |
| `EMAIL_PORT` | `587` | SMTP server port |
| `EMAIL_HOST_USER` | `""` | SMTP username |
| `EMAIL_HOST_PASSWORD` | `""` | SMTP password / app password |
| `EMAIL_USE_TLS` / `EMAIL_USE_SSL` | `True` / `False` | SMTP transport encryption flags |
| `DEFAULT_FROM_EMAIL` | `Support <noreply@example.com>` | Sender address for outbound password reset emails |
| `VITE_API_BASE_URL` | `/api` | Backend API base path for RTK Query (`baseApi.ts`) |
| `VITE_GOOGLE_CLIENT_ID` | — | Frontend Google OAuth Client ID; falls back to dev mock flow if unset |

---

## Testing

- **Backend**: Run `python manage.py test accounts` (or `project_apps.accounts`), covering Google OAuth token exchange & account linking, user registration, admin user role/activity endpoints, and end-to-end customer password reset, anti-enumeration, single-use invalidation, and JWT refresh blacklisting.
- **Frontend**: Run Vitest across `frontend/src/` (`LoginPage.test.tsx`, `RegisterPage.test.tsx`, `ForgotPasswordPage.test.tsx`, `ResetPasswordPage.test.tsx`, `OAuthCallbackPage.test.tsx`, `AccountPage.test.tsx`, `GoogleLoginButton.test.tsx`, `ProtectedRoute.test.tsx`, `AdminProtectedRoute.test.tsx`, and `authSlice.test.ts`).
