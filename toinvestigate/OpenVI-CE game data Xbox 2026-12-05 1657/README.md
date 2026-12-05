# OpenVI-CE game data (Xbox)

Exported 2026-12-05 16:57 from the game's own files. Nothing here is invented: every shop, item, price, position and text comes from a
game file, and each file records the game file it came from (`source`).

## Names

- The game stores most ids only as hashes. A name is written only when OpenVI-CE has a verified name that hashes back to the
  stored id. Everything else keeps its hash (`0x1234ABCD`) and is marked `"named": false` (or `"unnamed": true` in text tables).
- Newer OpenVI-CE versions know more names: export again later to pick them up. The hashes never change.

## Shops and catalogs

- `shops/shops.json`: every shop type (`shop_types`: menu tree with the game's menu category texts, the type's stock list)
  and every shop (`shops`): `stock_all` = the type's list plus the shop's own rows (each row says `from`), `stock_own`,
  and a second list the game stores per shop (`list_hash_F7CA4011`, meaning not proven yet).
- Each stock row: `item` (id), `name`, `display` (the item's text), `variant` (its colour or style text, when the game
  gives it one), `group` (its family), `price` (options: currency and amount), `menu_category` (the shop menu text the
  game files it under).
- `in_catalog: false` marks a stock item the game's item catalog does not hold (a bundle the shop sells as one item):
  its `price` and `bundle` contents come from the game's price list, and `group` is null (the game stores no family for it).
- `catalogs/<family>.json`: one file per item family, by the game's own group field (clothing, weapons, vehicles, vehicle
  mods, tattoos, hair, food and drink ...). Each item: id, name, display text, variant text, description, category,
  asset, tags, flags, price options, bundle contents and the awards that grant it. `catalogs/index.json` lists the
  families with counts.
- Display texts come from the game's item text tables (language: `display_language`): the text under the item's own id,
  or the texts the item catalog itself links to the item (clothing gives its product name as `display` and its colour as
  `variant`).
- Shops: the game data gives shops and shop types ids, not names. `venues` lists the places whose script data names the
  shop: the venue (its file name, e.g. a barber or gun shop and its area), its kind, position, interior and source file.
  A shop the game uses in many places lists all of them. Each shop type gives `venue_kinds` (the kinds of its shops'
  venues) and its stock profile (the most common item-name prefixes).

Shops: 453 shops of 27 shop types; 64329 stock rows, 8832 distinct items sold; 410 shops linked to their venue (1336 venue links).
Items: 27114 (27095 with a verified name, 22140 with display text, 24882 with a price); 25064 price entries, 26696 bundles, 2388 awards.

| Family file | Items | Named | With display text | With a price | Most common name prefixes |
|---|---:|---:|---:|---:|---|
| `catalogs/0x019332A3_FEE.json` | 598 | 598 | 475 | 594 | FEE 598 |
| `catalogs/0x06031D29_DISCOVERABLE.json` | 3 | 3 | 3 | 0 | DISCOVERABLE 3 |
| `catalogs/Ammo.json` | 28 | 28 | 24 | 26 | AMMO 28 |
| `catalogs/0x2740FCEB_WEAPONDECO.json` | 1786 | 1785 | 501 | 1616 | WEAPONDECO 1785, unnamed 1 |
| `catalogs/CHARACTER.json` | 1 | 1 | 0 | 0 | CHARACTER 1 |
| `catalogs/0x547CE092_VOUCHER.json` | 10 | 10 | 1 | 0 | VOUCHER 10 |
| `catalogs/0x6E4706C4_DOCUMENT.json` | 175 | 175 | 158 | 13 | DOCUMENT 175 |
| `catalogs/0x7A5E4819_VEHICLEMOD.json` | 14401 | 14389 | 11461 | 14401 | VEHICLEMOD 14056, VEHICLEPRESET 333, unnamed 12 |
| `catalogs/0x7B7BB1D7_GARAGE.json` | 130 | 130 | 2 | 3 | GARAGE 42, BANK 31, PROPERTY 13, CURRENCY 9 |
| `catalogs/0x7C503D13_CONSUMABLE.json` | 83 | 83 | 79 | 69 | CONSUMABLE 83 |
| `catalogs/0x89AAD2B0_PHONE.json` | 63 | 63 | 44 | 46 | PHONE 63 |
| `catalogs/0x8BC157A3_MISSION.json` | 29 | 29 | 27 | 7 | MISSION 29 |
| `catalogs/0x8FF8269F_COUPON.json` | 7 | 7 | 0 | 0 | COUPON 7 |
| `catalogs/0xA6D43A68_COLLECTIBLE.json` | 587 | 587 | 570 | 0 | COLLECTIBLE 587 |
| `catalogs/Property.json` | 41 | 41 | 21 | 20 | PROPERTY 41 |
| `catalogs/0xA9BB2DF5_CONTAINER.json` | 30 | 30 | 14 | 0 | CONTAINER 30 |
| `catalogs/0xAF36F79A_VALUABLE.json` | 23 | 23 | 22 | 0 | VALUABLE 23 |
| `catalogs/0xB9B40A57_COSMETIC.json` | 1452 | 1451 | 1403 | 1450 | COSMETIC 896, GROOM 211, GARMENT 154, GROOMCOLOR 124 |
| `catalogs/0xBE9763A8_CURRENCY.json` | 4 | 4 | 2 | 1 | CURRENCY 4 |
| `catalogs/Clothing.json` | 4859 | 4855 | 4839 | 4696 | GARMENT 4838, CHARACTER 15, unnamed 4, BASE 2 |
| `catalogs/0xC38FD3EF_WEAPONMOD.json` | 1555 | 1554 | 1302 | 1544 | WEAPONMOD 1350, WEAPONKIT 203, s16 1, unnamed 1 |
| `catalogs/0xCF1D734B_VEHICLE.json` | 12 | 12 | 12 | 0 | VEHICLE 12 |
| `catalogs/Vehicle.json` | 388 | 388 | 355 | 267 | VEHICLESPEC 387, VEHICLE 1 |
| `catalogs/accessory.json` | 1 | 1 | 0 | 0 | ACCESSORY 1 |
| `catalogs/Weapon.json` | 131 | 131 | 118 | 96 | WEAPONSPEC 131 |
| `catalogs/0xF5E1198B_TOOL.json` | 28 | 28 | 23 | 7 | TOOL 24, WEAPONMOD 4 |
| `catalogs/0xFE403402_COMMODITY.json` | 689 | 689 | 684 | 26 | COMMODITY 689 |

Names: 28685 written. 29 files, 55652121 bytes, 13.2 s.

