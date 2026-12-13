# bitxu-backup-service

Servei independent de **Bitxu Managed S3** per a còpies de seguretat Zero-Knowledge amb quotes estrictes d'espai per nivells, facturació via Stripe i aplicació de polítiques de retenció GFS (*daily / weekly / monthly*).

> Llicència: `Elastic-2.0` — compatible amb clústers sobirans `bitxu-ctl` sense dependència obligatòria: els clústers Bitxu poden usar el seu propi S3, el mòdul local plugable `bitxu-mod-s3`, o aquest servei gestionat.

## Plans i quotes

| Pla | Capacitat | Límit de retenció (diari / setmanal / mensual) | Variable Stripe |
| --- | --- | --- | --- |
| `tier-100gb` | 100 GiB | 30 / 12 / 12 | `STRIPE_PRICE_100GB` |
| `tier-500gb` | 500 GiB | 90 / 26 / 24 | `STRIPE_PRICE_500GB` |
| `tier-1tb` | 1 TiB | 365 / 52 / 60 | `STRIPE_PRICE_1TB` |

## Endpoints principals

- `GET /healthz`: salut del servei.
- `GET /api/plans`: catàleg de plans i límits de retenció.
- `POST /api/instances`: aprovisiona una instància (`instance_token`, `access_key`, `secret_key`, `s3_bucket`).
- `GET /api/instances/me`: estat de quota (`used_bytes`, `quota_bytes`, `remaining_bytes`, `subscription_status`).
- `POST /api/billing/checkout`: crea sessió Stripe Checkout per contractar o ampliar capacitat.
- `POST /api/billing/stripe/webhook`: processa webhooks Stripe signats (`Stripe-Signature` HMAC-SHA256) i actualitza pla/quota/estat.
- `PUT|GET|HEAD|DELETE /s3/{bucket}/{key}` i `GET /s3/{bucket}?list-type=2&prefix=...`: gateway S3 amb **quota dura** (`507 Insufficient Storage` / `QuotaExceeded`, `402 Payment Required` si la subscripció està cancel·lada).
- `POST /api/retention/apply`: aplica retenció per app/filesystem respectant el topall del pla contractat.

## Verificació local

```bash
./scripts/validate.sh
```
