# Phase 4 menu map

## Old screens still reachable and replacement

Old callbacks are still routed by `bot/menu_v3/router.py::handle_legacy_callback` and by the legacy router in `bot/handlers/callbacks.py`.

| Old screen / callback | New screen |
|---|---|
| `user:menu`, `back:main` | `bot/menu_v3/user.py::screen_user_menu` (User Panel) |
| `admin:menu`, `back:admin` | `bot/menu_v3/admin.py::screen_admin_menu` (Admin Panel) |
| `user:account`, `user:me` | `bot/menu_v3/user.py::screen_account` |
| `user:reports`, `back:reports` | `bot/menu_v3/user.py::screen_reports` |
| `user:notif:*` | `bot/menu_v3/user.py::screen_notifications` |
| `user:help*`, `user:support*` | `bot/menu_v3/user.py::screen_help` / support screens |
| `user:image` / image actions | `bot/menu_v3/user.py::screen_images` + `bot/handlers/image_ops.py` |
| `user:discover*`, `dscan:*` | discovery screens in callbacks/menu v3 |
| `user:portscan`, `user:ws`, `user:tools` | tool screens in callbacks/menu v3 |
| admin users/scans/requests/ops callbacks | admin screens in `bot/menu_v3/admin.py` |

## Retirement

No old working screen was removed in Phase 4. Old callbacks still open the matching new screen.
