# bitxu-backup-service

Servei independent de **Bitxu Cloud Storage** amb **risc zero (*pay-first*)**: primer cobra via Stripe Checkout, després aprovisiona automàticament la **Hetzner Storage Box** dedicada (`bx11` / `bx21` / `bx31` / `bx41`) via `POST /v1/storage_boxes`, i ofereix emmagatzematge Zero-Knowledge amb trànsit il·limitat i **≥ 100% de markup verificat** sobre el cost real.

> Llicència: `Elastic-2.0` — compatible amb clústers sobirans `bitxu-ctl` sense dependència obligatòria.

## Plans directes Hetzner (≥ 100% markup garantit)

| Pla | Capacitat | Producte Hetzner | Cost Hetzner (s/IVA) | Preu Bitxu | Trànsit | Variable Stripe |
| --- | --- | --- | --- | --- | --- | --- |
| `tier-free` | 2 GiB | Local (Bitxu server) | 0 € | **0 €/mes** | 10 GiB/mes | — |
| `tier-1tb` | 1 TiB | `bx11` (auto API) | 3,20 € | **7,90 €/mes** | Il·limitat | `STRIPE_PRICE_1TB` |
| `tier-5tb` | 5 TiB | `bx21` (auto API) | 10,90 € | **24,00 €/mes** | Il·limitat | `STRIPE_PRICE_5TB` |
| `tier-10tb` | 10 TiB | `bx31` (auto API) | 20,80 € | **45,00 €/mes** | Il·limitat | `STRIPE_PRICE_10TB` |
| `tier-20tb` | 20 TiB | `bx41` (auto API) | 40,60 € | **89,00 €/mes** | Il·limitat | `STRIPE_PRICE_20TB` |
| `tier-66tb` | ~66 TiB | `sx65` (4×22 TB RAID-5) | 274,00 € | **590,00 €/mes** | Il·limitat | `STRIPE_PRICE_66TB` |
| `tier-154tb` | ~154 TiB | `sx135` (8×22 TB RAID-5) | 449,00 € | **950,00 €/mes** | Il·limitat | `STRIPE_PRICE_154TB` |

## Flux sense risc (*Pay-First*)

1. `POST /api/instances` activa sempre **`tier-free` (2 GiB)** sense comprar res a Hetzner.
2. L'usuari paga per avançat via `POST /api/billing/checkout` (Stripe).
3. El webhook signat `POST /api/billing/stripe/webhook` (`checkout.session.completed`) crea la **Storage Box** dedicada (`bx11`–`bx41`) via API d'Hetzner (o marca `pending_dedicated_provisioning` per a `sx65`/`sx135`).
4. Les operacions `PUT`/`GET`/`DELETE` passen per WebDAV sobre HTTPS cap a la seva Storage Box dedicada (amb quota dura `507`).
5. Si fa upgrade (`customer.subscription.updated`), executa `POST /v1/storage_boxes/{id}/actions/change_type`. Si cancel·la (`customer.subscription.deleted`), bloqueja pujades (`402`) i opcionalment elimina la caixa si `BITXU_HETZNER_AUTO_DELETE_ON_CANCEL=true`.

## Variables d'entorn

| Variable | Per defecte | Descripció |
| --- | --- | --- |
| `BITXU_HETZNER_API_TOKEN` | — | Token API de la Consola Hetzner (activa aprovisionament automàtic de Storage Boxes). |
| `BITXU_HETZNER_LOCATION` | `fsn1` | Ubicació UE (`fsn1`, `hel1`). |
| `BITXU_HETZNER_AUTO_DELETE_ON_CANCEL` | `false` | Elimina automàticament la Storage Box en cancel·lar subscripció (`false` per evitar pèrdua accidental de dades). |
| `BITXU_HETZNER_S3_ACCESS_KEY` / `SECRET_KEY` | — | Fallback S3 SigV4 opcional per a objectes sense Storage Box pròpia. |
| `STRIPE_SECRET_KEY` / `STRIPE_WEBHOOK_SECRET` | — | Credencials Stripe per a cobrament previ i verificació HMAC. |
| `BITXU_CORS_ORIGIN` | `https://bitxu.com` | Origen CORS autoritzat per a l'onboarding web. |

## Verificació local

```bash
cargo test
```
