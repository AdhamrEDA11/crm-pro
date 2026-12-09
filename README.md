[![The cover of the CRM Pro overview](images/00-cover.png)](docs/crm-pro-overview.pdf)

**[Read the overview (PDF)](docs/crm-pro-overview.pdf)** · one page: what it is, the modules, the stack, and what is in the repository

# CRM Pro

A business management platform for small businesses. One codebase covers ten business types: a company signs up, picks its industry, and gets the workspace that fits it. Gyms get members, subscriptions and QR check-in; restaurants get tables, orders and a menu; teachers get students, courses, attendance and grades; everyone else gets the general CRM with customers, deals, activities and campaigns.

**Live app: https://crm-pro-v2-c965b.web.app/**

The live site is a Firebase Hosting deploy of the files in this repository. The build stamp in `version.json` (`202605041252`) matches what the deployed site serves.

## What a visitor gets

- The landing page (`index.html`) in English or Arabic, with the ten modules, the feature list and the free-tier pricing block.
- `login.html`: sign in, create an account, Google sign in, password reset. New accounts pick a business type from ten cards (gym, teacher, clinic, restaurant, real estate, retail, freelance, sales, NGO, other).
- `dashboard.html` requires a session. Opened without one, it sends the visitor to `login.html`.
- `god-panel.html` is the super-admin console. It renders a login form and shows no data to an unauthenticated visitor.

## Modules

Three industries have a module of their own: gym, restaurant and teacher. `app.js` routes on the `projectType` field of the signed-in user's document and hands those three to `gym.js`, `restaurant.js` and `edu.js`.

The other industries offered at signup, clinic, real estate, retail, freelance, sales, NGO and other, run on the generic CRM: customers, deals, activities, campaigns, staff and roles.

Every type shares the same base: auth, staff and roles, CSV export, charts, English and Arabic, dark mode.

## Stack

- Static front end: plain HTML, CSS and JavaScript. No framework, no bundler, no build step.
- Firebase 10.12.0 loaded as ES modules from the gstatic CDN: Auth and Firestore.
- Firebase Authentication: email and password, Google sign in, email verification on register, password reset.
- Cloud Firestore for all data, with security rules that scope every read and write to a signed-in user and their tenant.
- Firebase Hosting: flat deploy from the repo root, `cleanUrls`, a catch-all rewrite to `index.html`, `no-store` headers on HTML, one-year immutable caching on versioned JS and CSS.
- Service worker (`sw.js`) plus `version.json` polled every two minutes, so open tabs show an "update available" banner after a deploy instead of silently running old code.
- CDN scripts: Chart.js, Font Awesome, Google Fonts, qrcodejs for member check-in QR codes, reCAPTCHA (explicit render).

## How it fits together

`dashboard.html` is only a shell: a loading screen, an empty `<div id="app">`, a session-expiry warning, and a chained loader that appends the scripts in order: `app.js`, `security.js`, `gym.js`, `gym_welcome.js`, `edu.js`, `edu_welcome.js`, `edu_wa_auto.js`, `restaurant.js`, `restaurant_welcome.js`.

`app.js` does the work: it renders the interface into `#app`, gates on the auth state (no session means `login.html`), and routes by the `projectType` field on the signed-in user's document to the gym, restaurant or teacher module.

`firebase.js` initialises the SDK, publishes the Firestore and Auth helpers on `window`, and adds a `localStorage` cache with a time to live per collection (members 5 minutes, trainers 15, attendance 2, and so on).

Tenant model: a user document carries `projectType` plus an owner id (`crmOwnerId`, `gymOwnerId`, `teacherOwnerId`, `restOwnerId`). Business records live in subcollections under the owner's own document, `users/{ownerUid}/customers`, `users/{ownerUid}/gym_members`, `users/{ownerUid}/rest_orders` and so on, and `firestore.rules` checks the owner id on every access. Staff accounts are user documents pointing at the owner's id, with a role.

## Repository layout

| File | Role |
| --- | --- |
| `index.html` | Marketing landing page, EN/AR toggle, ten module cards, features, pricing, WhatsApp contact |
| `login.html` | Sign in, create account, Google sign in, password reset, business type picker |
| `dashboard.html` | App shell: loader, `#app` mount, session warning, script loader, service worker registration, version polling |
| `app.js` | Core app: auth flow, router, CRM screens (customers, deals, activities, campaigns), user and role management, CSV export, charts, English/Arabic strings |
| `firebase.js` | Firebase init, SDK helpers on `window`, localStorage cache layer |
| `security.js` | SHA-256 PIN hashing and verification, geolocation and geofence distance helpers used by gym check-in |
| `gym.js`, `gym_welcome.js`, `gym_mobile_fix.css` | Gym module: members, subscriptions, QR check-in, trainers, classes, attendance, payments, staff, expenses, PT sessions, blacklist |
| `restaurant.js`, `restaurant_welcome.js`, `restaurant_mobile_fix.css` | Restaurant module: tables, orders, menu categories and items, reservations, staff, payments, expenses |
| `edu.js`, `edu_welcome.js`, `edu_mobile_fix.css`, `edu_mobile_patch.js` | Teacher module: students, courses, attendance, grades, payments |
| `edu_wa_auto.js` | WhatsApp messaging for the teacher module through UltraMsg, using the instance id and token stored on the teacher's profile |
| `ed.js` | Earlier copy of the education module, not loaded by any page (see Known rough edges) |
| `god-panel.html`, `gp.js`, `gp.css` | Super-admin console: sub-admins, audit log, payments, issues, announcements, security logs |
| `style.css` | Main app styles |
| `sw.js` | Service worker: network-first HTML, cache-first for versioned JS and CSS |
| `version.json` | Build stamp, polled by every open tab |
| `firebase.json`, `.firebaserc` | Hosting and Firestore config, default project `crm-pro-v2-c965b` |
| `firestore.rules` | Access rules: 56 match blocks, role and tenant checks, helper functions |
| `firestore.indexes.json` | Composite indexes |
| `deploy.sh` | Bumps the `?v=` cache buster in the HTML, `SW_VERSION` in `sw.js` and `version.json`, then deploys hosting |
| `.gitignore` | Standard Firebase ignores, including `.firebase/` |

30 files, about 2.3 MB of source.

## Running it locally

Any static file server works, because there is no build step:

```
npx serve .
```

or

```
firebase serve --only hosting
```

To run it against your own Firebase project: replace the `firebaseConfig` object at the top of `firebase.js`, add your hostname under Authentication, Settings, Authorized domains, and deploy the rules with `firebase deploy --only firestore:rules`.

## Deploying

```
./deploy.sh
```

The script writes a new build stamp into `dashboard.html`, `login.html`, `index.html`, `sw.js` and `version.json`, then runs `firebase deploy --only hosting`. Bumping the stamp is what makes open tabs pick up the new files; without it, cached JS and CSS keep running.

Two notes: `deploy.sh` uses `sed -i`, which needs `sed -i ''` on macOS. And `firebase.json` sets `"public": "."`, so the deploy uploads the repository root, skipping dotfiles, markdown, `firestore.rules` and `firestore.indexes.json`.

## Security notes

- The Firebase web API key in `firebase.js` and `gp.js` is a public project identifier, not a credential. It ships to every browser that loads the site. Access control lives in `firestore.rules`, not in hiding the key.
- The super admin's Firebase UID is a placeholder in this copy, `REPLACE_WITH_SUPER_ADMIN_UID`, in `firestore.rules` (`isSuperAdmin()`) and at the top of `gp.js` (`SUPER_ADMIN_UID`). Set the real value at deploy time. Until you do, nobody passes `isSuperAdmin()`.
- Anonymous access is closed. Reading a collection without signing in returns `PERMISSION_DENIED`, and no rule in the file allows unconditional access.
- Self signup is constrained: a new user document must have `role == 'User'`, may not set any owner id, and the owner may not change its own role or owner ids afterwards.
- No service account keys, private keys or third party tokens are in this code. The WhatsApp integration reads its UltraMsg instance id and token from the signed-in teacher's profile at runtime.
- The landing page hardcodes a WhatsApp contact number.

## Known rough edges

- `ed.js` (294 KB) is an earlier copy of the education module. No page loads it; `edu.js` is the one in use. It is kept here because it was in the source folder.
- `app.js` checks `config/version` on load, and the rules only let signed-in users read it, so anonymous visitors log a `permission-denied` warning in the console. Harmless, but noisy.
- The landing page carries only figures the code backs up: ten business types from the module grid, three dedicated modules, two languages, and free forever. It no longer claims usage, revenue or satisfaction numbers, because nothing in the code produces them.

## Licence

MIT, see [LICENSE](LICENSE). The written documents and images are © 2026 Adham Reda.
