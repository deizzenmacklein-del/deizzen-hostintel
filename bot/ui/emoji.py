"""Centralized emoji registry for DEIZZEN HOSTINTEL.

Emoji mappings live in the database under ``emoji_mappings`` and are cached in
memory so existing synchronous keyboard builders keep working.  Every lookup
falls back to the safe default mapping, so a missing, disabled or invalid
configuration can never stop a menu from opening.
"""
import re
import uuid
from datetime import datetime, timezone

from database.db import get_db, now_iso

# Stable mapping keys.  Defaults are the Phase 1 required initial values.
DEFAULT_MAPPINGS = {
    # Branding
    "brand.primary": ("Branding", "Brand", "⚡", "Primary brand mark"),
    "brand.signature": ("Branding", "Brand signature", "⚡", "Brand signature mark"),
    "brand.admin": ("Branding", "Admin control center", "👑", "Administrator heading"),
    "brand.owner": ("Branding", "Project owner", "👑", "Owner line"),
    "brand.developer": ("Branding", "Developer", "🛠️", "Developer line"),
    # Main navigation
    "navigation.user_panel": ("Main Navigation", "User Panel", "👤", "Open User Panel"),
    "navigation.admin_panel": ("Main Navigation", "Admin Panel", "🛡️", "Open Admin Panel"),
    "navigation.features": ("Main Navigation", "Features", "🧩", "Open Admin Features"),
    "navigation.secondary_menu": ("Main Navigation", "Menu", "📂", "Open secondary menu"),
    "navigation.back": ("Navigation and Back Buttons", "Back", "↩️", "Previous screen"),
    "navigation.back_submenu": ("Navigation and Back Buttons", "Back to Submenu", "↩️", "Parent submenu"),
    "navigation.back_section": ("Navigation and Back Buttons", "Back to Section", "↩️", "Parent section"),
    "navigation.dashboard": ("Navigation and Back Buttons", "Main Dashboard", "🏠", "Main dashboard"),
    "navigation.previous": ("Navigation and Back Buttons", "Previous", "⬅️", "Previous page"),
    "navigation.next": ("Navigation and Back Buttons", "Next", "➡️", "Next page"),
    "navigation.refresh": ("Navigation and Back Buttons", "Refresh", "🔄", "Refresh current screen"),
    "navigation.cancel": ("Navigation and Back Buttons", "Cancel", "❌", "Cancel action"),
    "navigation.refresh_small": ("Navigation and Back Buttons", "Refresh icon", "↻", "Small refresh icon"),
    "navigation.restore": ("Navigation and Back Buttons", "Restore", "↺", "Restore defaults action"),
    # User panel
    "user.reports": ("User Panel", "My Reports", "📄", "My Reports"),
    "user.history": ("User Panel", "Scan History", "🗂️", "Scan History"),
    "user.account": ("User Panel", "My Account", "👤", "My Account"),
    "user.notifications": ("User Panel", "Notifications", "🔔", "Notifications"),
    "user.import": ("User Panel", "Import", "📥", "Import targets"),
    "user.help": ("User Panel", "Help & Contact", "❓", "Help and contact"),
    "user.request": ("User Panel", "Send Request", "📝", "Send a request"),
    "user.invoices": ("User Panel", "My Invoices", "🧾", "My Invoices"),
    # Admin panel
    "admin.messages": ("Admin Panel", "Message Users", "✉️", "Message Users"),
    "admin.messages.one": ("Admin Panel", "Message One User", "👤", "Message one user"),
    "admin.messages.selected": ("Admin Panel", "Message Selected Users", "👥", "Message selected users"),
    "admin.messages.all": ("Admin Panel", "Message All Eligible Users", "📢", "Message all eligible users"),
    "admin.messages.by_status": ("Admin Panel", "Message by Account Status", "🏷️", "Message by account status"),
    "admin.messages.by_group": ("Admin Panel", "Message by User Group", "👥", "Message by user group"),
    "admin.messages.reports": ("Admin Panel", "Broadcast Stored Report", "📄", "Broadcast stored report"),
    "admin.messages.history": ("Admin Panel", "Message History", "📜", "Message history"),
    "admin.messages.failed": ("Admin Panel", "Failed Deliveries", "⚠️", "Failed deliveries"),
    "admin.messages.templates": ("Admin Panel", "Saved Templates", "📝", "Saved message templates"),
    "admin.invoices": ("Admin Panel", "Invoice Management", "🧾", "Invoice Management"),
    "invoices.management": ("Admin Panel", "Invoice Management", "🧾", "Invoice Management"),
    "admin.overview": ("System Overview", "System Overview", "📊", "System monitoring"),
    "admin.users_access": ("Users & Access", "Users & Access", "👥", "Users and access"),
    "users.pending": ("Users & Access", "Pending Requests", "🕒", "Pending requests"),
    "users.approved": ("Users & Access", "Approved Users", "✅", "Approved users"),
    "users.rejected": ("Users & Access", "Rejected Users", "❌", "Rejected users"),
    "users.blocked": ("Users & Access", "Blocked Users", "🚫", "Blocked users"),
    "users.suspended": ("Users & Access", "Suspended Users", "⏸️", "Suspended users"),
    "users.administrators": ("Users & Access", "Administrators", "👑", "Administrators"),
    "users.all": ("Users & Access", "All Registered Users", "👥", "All registered users"),
    "users.search": ("Users & Access", "User Search", "🔍", "User search"),
    "users.permissions": ("Users & Access", "Access & Permissions", "🔐", "Access and permissions"),
    "users.activity": ("Users & Access", "User Activity", "📜", "User activity"),
    "admin.source_registry": ("Source Registry", "Source Registry", "🗄️", "Source registry"),
    "sources.all": ("Source Registry", "All Sources", "🗄️", "All sources"),
    "sources.domains": ("Source Registry", "Domains", "🌐", "Domains"),
    "sources.hosts": ("Source Registry", "Hostnames & URLs", "🔗", "Hostnames and URLs"),
    "sources.subdomains": ("Source Registry", "Subdomains", "🔎", "Subdomains"),
    "sources.ipv4": ("Source Registry", "IPv4 Addresses", "4️⃣", "IPv4 addresses"),
    "sources.ipv6": ("Source Registry", "IPv6 Addresses", "6️⃣", "IPv6 addresses"),
    "sources.imported": ("Source Registry", "Imported Sources", "📥", "Imported sources"),
    "sources.discovered": ("Source Registry", "Discovered Sources", "🛰️", "Discovered sources"),
    "sources.verified": ("Source Registry", "Verified Sources", "✅", "Verified sources"),
    "sources.unverified": ("Source Registry", "Unverified Sources", "⚪", "Unverified sources"),
    "sources.rejected": ("Source Registry", "Rejected Sources", "❌", "Rejected sources"),
    "sources.duplicates": ("Source Registry", "Duplicate Records", "🧩", "Duplicate records"),
    "sources.search": ("Source Registry", "Search Sources", "🔍", "Search sources"),
    "sources.refresh": ("Source Registry", "Refresh", "↻", "Refresh sources"),
    "admin.scan_operations": ("Scan & Operations", "Scan & Operations", "🔍", "Scan operations"),
    "admin.reporting": ("Reporting & Analytics", "Reporting & Analytics", "📈", "Reporting and analytics"),
    "reports.analytics": ("Reporting & Analytics", "Analytics Dashboard", "📊", "Analytics dashboard"),
    "reports.scans": ("Reporting & Analytics", "Scan Statistics", "🔢", "Scan statistics"),
    "reports.users": ("Reporting & Analytics", "User Activity Analytics", "👥", "User activity analytics"),
    "reports.sources": ("Reporting & Analytics", "Source & Discovery Analytics", "🛰️", "Source and discovery analytics"),
    "reports.archive": ("Reporting & Analytics", "Report Archive", "🗄️", "Report archive"),
    "reports.evidence": ("Reporting & Analytics", "Image & Visual Evidence", "🖼️", "Image and visual evidence"),
    "reports.templates": ("Reporting & Analytics", "Report Templates", "📋", "Report templates"),
    "reports.exports": ("Reporting & Analytics", "Export Management", "📤", "Export management"),
    "reports.schedules": ("Reporting & Analytics", "Scheduled Reports", "🗓️", "Scheduled reports"),
    "admin.system": ("System Administration", "System Administration", "⚙️", "System administration"),
    # Scanner tools
    "scanner.image": ("Scanner Tools", "Image Scanner", "🖼️", "Image Scanner"),
    "scanner.host": ("Scanner Tools", "Host Scanner", "🌐", "Host Scanner"),
    "scanner.subdomain": ("Scanner Tools", "Subdomain Discovery", "🔎", "Subdomain Discovery"),
    "scanner.websocket": ("Scanner Tools", "WebSocket Tester", "🔌", "WebSocket Tester"),
    # Scan status
    "status.pending": ("Scan Status", "Pending", "🕒", "Pending"),
    "status.queued": ("Scan Status", "Queued", "🕒", "Queued"),
    "status.running": ("Scan Status", "Running", "🔄", "Running"),
    "status.completed": ("Scan Status", "Completed", "✅", "Completed"),
    "status.failed": ("Scan Status", "Failed", "⚠️", "Failed"),
    "status.cancelled": ("Scan Status", "Cancelled", "⛔", "Cancelled"),
    # Account status
    "status.approved": ("Account Status", "Approved", "✅", "Approved"),
    "status.rejected": ("Account Status", "Rejected", "❌", "Rejected"),
    "status.blocked": ("Account Status", "Blocked", "🚫", "Blocked"),
    "status.suspended": ("Account Status", "Suspended", "⏸️", "Suspended"),
    "status.active": ("Account Status", "Active", "🟢", "Active"),
    "status.verified": ("Account Status", "Verified", "✅", "Verified"),
    "status.unverified": ("Account Status", "Unverified", "⚪", "Unverified"),
    # Notifications
    "notifications.center": ("Notifications", "Notifications", "🔔", "Notification center"),
    "notifications.unread": ("Notifications", "Unread", "🔴", "Unread notification"),
    "notifications.read": ("Notifications", "Read", "✅", "Read notification"),
    # Invoices and payments
    "invoices.draft": ("Invoices and Payments", "Draft", "📝", "Draft invoice"),
    "invoices.unpaid": ("Invoices and Payments", "Unpaid", "🟡", "Unpaid invoice"),
    "invoices.partially_paid": ("Invoices and Payments", "Partially Paid", "🟠", "Partially paid invoice"),
    "invoices.paid": ("Invoices and Payments", "Paid", "✅", "Paid invoice"),
    "invoices.overdue": ("Invoices and Payments", "Overdue", "🔴", "Overdue invoice"),
    "invoices.cancelled": ("Invoices and Payments", "Cancelled", "⛔", "Cancelled invoice"),
    "payments.record": ("Invoices and Payments", "Payment", "💳", "Payment"),
    "payments.proof": ("Invoices and Payments", "Payment Proof", "📤", "Payment proof"),
    # Reports and exports
    "documents.information": ("Reports and Exports", "Document information", "📄", "Document information heading"),
    "documents.field": ("Reports and Exports", "Document field", "🏷️", "Document information field marker"),
    "documents.report_information": ("Reports and Exports", "Report information", "📄", "Report information heading"),
    "documents.warnings": ("Reports and Exports", "Report warnings", "⚠️", "Report warnings heading"),
    "documents.report_header": ("Reports and Exports", "Report header", "📄", "Report document heading marker"),
    "reports.pdf": ("Reports and Exports", "PDF", "📄", "PDF export"),
    "reports.txt": ("Reports and Exports", "TXT", "📝", "TXT export"),
    "reports.csv": ("Reports and Exports", "CSV", "📊", "CSV export"),
    "reports.excel": ("Reports and Exports", "Excel", "📊", "Excel export"),
    "reports.generate": ("Reports and Exports", "Generate Report", "📄", "Generate report"),
    "reports.download": ("Reports and Exports", "Download", "📥", "Open the download format menu"),
    "navigation.download": ("Navigation and Back Buttons", "Download", "📥", "Download report action"),
    "admin.export": ("Admin Panel", "Export Data", "📤", "Admin Panel CSV or Excel data export"),
    "discovery.verified": ("Subdomain Discovery", "Verified", "✅", "Verified hosts category"),
    "discovery.priority": ("Subdomain Discovery", "Priority", "⭐", "Priority hosts category"),
    "discovery.unverified": ("Subdomain Discovery", "Unverified", "⚠️", "Unverified hosts category"),
    "discovery.rejected": ("Subdomain Discovery", "Rejected", "❌", "Rejected hosts category"),
    # Security
    "security.management": ("Security", "Security & Access", "🔐", "Security management"),
    "security.denied": ("Security", "Denied", "⛔", "Access denied"),
    "security.lockdown": ("Security", "Lockdown", "🔒", "Emergency lockdown"),
    # Database and backups
    "database.management": ("Database and Backups", "Database Management", "🗄️", "Database management"),
    "backup.management": ("Database and Backups", "Backup & Recovery", "💾", "Backup and recovery"),
    "backup.create": ("Database and Backups", "Create Backup", "💾", "Create backup"),
    # Providers
    "providers.management": ("Providers", "Provider Integrations", "🔗", "Provider integrations"),
    # Errors / warnings / success
    "messages.error": ("Errors and Warnings", "Error", "❌", "Error message"),
    "messages.warning": ("Errors and Warnings", "Warning", "⚠️", "Warning message"),
    "messages.success": ("Success and Confirmation", "Success", "✅", "Success message"),
    "messages.confirm": ("Success and Confirmation", "Confirm", "✅", "Confirmation"),
    "messages.info": ("Errors and Warnings", "Information", "ℹ️", "Information message"),
    # Images and evidence
    "images.evidence": ("Image and Evidence Management", "Image Evidence", "🖼️", "Image and evidence management"),
    "images.upload": ("Image and Evidence Management", "Upload Image", "📤", "Upload image"),
    "images.gallery": ("Image and Evidence Management", "Evidence Gallery", "🖼️", "Evidence gallery"),

    'ui.add_search_users_dd8d53': ('Admin Panel', 'Add / Search Users', '➕', 'Configurable interface label: Add / Search Users'),
    'ui.add_template_5b43a2': ('Admin Panel', 'Add Template', '➕', 'Configurable interface label: Add Template'),
    'ui.all_deliveries_1daa97': ('Admin Panel', 'All Deliveries', '📜', 'Configurable interface label: All Deliveries'),
    'ui.all_eligible_users_e6ed25': ('Admin Panel', 'All Eligible Users', '📢', 'Configurable interface label: All Eligible Users'),
    'ui.all_users_55ebf4': ('Admin Panel', 'All Users', '✉️', 'Configurable interface label: All Users'),
    'ui.attach_document_8064ff': ('Admin Panel', 'Attach Document', '📎', 'Configurable interface label: Attach Document'),
    'ui.attach_photo_a385a9': ('Admin Panel', 'Attach Photo', '📎', 'Configurable interface label: Attach Photo'),
    'ui.broadcast_detail_622719': ('Admin Panel', 'Broadcast Detail', '📨', 'Configurable interface label: Broadcast Detail'),
    'ui.clear_selection_c32d5c': ('Admin Panel', 'Clear Selection', '🧹', 'Configurable interface label: Clear Selection'),
    'ui.compose_a47123': ('Admin Panel', 'Compose', '✉️', 'Configurable interface label: Compose'),
    'ui.compose_message_recipients_de8050': ('Admin Panel', 'Compose Message (  recipients)', '✉️', 'Configurable interface label: Compose Message (  recipients)'),
    'ui.compose_selected_recipients_3a4902': ('Admin Panel', 'Compose to   selected recipients', '✉️', 'Configurable interface label: Compose to   selected recipients'),
    'ui.confirm_send_recipients_a17df2': ('Admin Panel', 'Confirm & Send to   Recipients', '✅', 'Configurable interface label: Confirm & Send to   Recipients'),
    'ui.confirm_send_report_recipients_e8341e': ('Admin Panel', 'Confirm & Send Report to   Recipients', '✅', 'Configurable interface label: Confirm & Send Report to   Recipients'),
    'ui.deizzen_hostintel_powered_deizzen_001_248c01': ('Admin Panel', 'DEIZZEN HOSTINTEL · POWERED BY DEIZZEN 001', '⚡', 'Configurable interface label: DEIZZEN HOSTINTEL · POWERED BY DEIZZEN 001'),
    'ui.delivered_7b4371': ('Admin Panel', '·   delivered', '📨', 'Configurable interface label: ·   delivered'),
    'ui.delivery_history_e5e572': ('Admin Panel', 'Delivery History', '📜', 'Configurable interface label: Delivery History'),
    'ui.disable_491938': ('Admin Panel', 'Disable', '⏸️', 'Configurable interface label: Disable'),
    'ui.done_selecting_e36a5e': ('Admin Panel', 'Done Selecting', '🟢', 'Configurable interface label: Done Selecting'),
    'ui.edit_message_f4852a': ('Admin Panel', 'Edit Message', '✏️', 'Configurable interface label: Edit Message'),
    'ui.eligible_8038c4': ('Admin Panel', '(  eligible)', '🏷️', 'Configurable interface label: (  eligible)'),
    'ui.glyph_black_rightwards_arrow_7e0a62': ('Admin Panel', '➡️', '➡️', 'Configurable interface label: '),
    'ui.glyph_busts_in_silhouette_b5848e': ('Admin Panel', '👥', '👥', 'Configurable interface label: '),
    'ui.glyph_cross_mark_dc95ab': ('Admin Panel', '❌', '❌', 'Configurable interface label: '),
    'ui.glyph_envelope_3b6719': ('Admin Panel', '✉️', '✉️', 'Configurable interface label: '),
    'ui.glyph_incoming_envelope_3bebbb': ('Admin Panel', '📨', '📨', 'Configurable interface label: '),
    'ui.glyph_large_green_circle_5bbab2': ('Admin Panel', '🟢', '🟢', 'Configurable interface label: '),
    'ui.glyph_leftwards_black_arrow_520ae1': ('Admin Panel', '⬅️', '⬅️', 'Configurable interface label: '),
    'ui.glyph_no_entry_sign_1fee3b': ('Admin Panel', '🚫', '🚫', 'Configurable interface label: '),
    'ui.glyph_page_facing_up_c898d4': ('Admin Panel', '📄', '📄', 'Configurable interface label: '),
    'ui.glyph_paperclip_99ccc3': ('Admin Panel', '📎', '📎', 'Configurable interface label: '),
    'ui.glyph_public_address_loudspeaker_154b98': ('Admin Panel', '📢', '📢', 'Configurable interface label: '),
    'ui.glyph_white_heavy_check_mark_1cee94': ('Admin Panel', '✅', '✅', 'Configurable interface label: '),
    'ui.group_16b2a3': ('Admin Panel', 'Group:', '👥', 'Configurable interface label: Group:'),
    'ui.individual_delivery_records_56996b': ('Admin Panel', 'Individual Delivery Records', '📜', 'Configurable interface label: Individual Delivery Records'),
    'ui.label_18a2c7': ('Admin Panel', '·   ·', '📄', 'Configurable interface label: ·   ·'),
    'ui.label_4d775e': ('Admin Panel', '·', '📄', 'Configurable interface label: ·'),
    'ui.label_aa21b5': ('Admin Panel', '·', '🖼️', 'Configurable interface label: ·'),
    'ui.label_ae69e8': ('Admin Panel', '·   ·', '🖼️', 'Configurable interface label: ·   ·'),
    'ui.label_e095ad': ('Admin Panel', '·   ·', '✉️', 'Configurable interface label: ·   ·'),
    'ui.message_deizzen_hostintel_administrator_n_1959c3': ('Admin Panel', 'Message from the DEIZZEN HOSTINTEL administrator\\n\\n', '📩', 'Configurable interface label: Message from the DEIZZEN HOSTINTEL administrator\\n\\n'),
    'ui.message_history_fb62b5': ('Admin Panel', 'Message History', '📜', 'Configurable interface label: Message History'),
    'ui.message_users_7d9edf': ('Admin Panel', 'Message Users', '❌', 'Configurable interface label: Message Users'),
    'ui.one_user_e61d5c': ('Admin Panel', 'One User', '👤', 'Configurable interface label: One User'),
    'ui.powered_deizzen_001_30ab6b': ('Admin Panel', 'POWERED BY DEIZZEN 001', '⚡', 'Configurable interface label: POWERED BY DEIZZEN 001'),
    'ui.remove_ad4056': ('Admin Panel', 'Remove   ·', '➖', 'Configurable interface label: Remove   ·'),
    'ui.replace_document_bd6dc5': ('Admin Panel', 'Replace Document', '📎', 'Configurable interface label: Replace Document'),
    'ui.replace_photo_f03920': ('Admin Panel', 'Replace Photo', '📎', 'Configurable interface label: Replace Photo'),
    'ui.retry_0ce9f5': ('Admin Panel', 'Retry', '🔁', 'Configurable interface label: Retry'),
    'ui.selected_users_91e71d': ('Admin Panel', 'Selected Users', '👥', 'Configurable interface label: Selected Users'),
    'ui.send_document_059dc8': ('Admin Panel', 'Send Document', '📎', 'Configurable interface label: Send Document'),
    'ui.send_message_08a184': ('Admin Panel', 'Send Message', '✉️', 'Configurable interface label: Send Message'),
    'ui.send_numeric_telegram_id_a6d83d': ('Admin Panel', 'Send a numeric Telegram ID.', '⚠️', 'Configurable interface label: Send a numeric Telegram ID.'),
    'ui.status_312cf8': ('Admin Panel', 'Status:', '🏷️', 'Configurable interface label: Status:'),
    'ui.template_saved_b2dc0f': ('Admin Panel', 'Template saved:', '✅', 'Configurable interface label: Template saved:'),
    'ui.use_ee322e': ('Admin Panel', 'Use', '✉️', 'Configurable interface label: Use'),
    'ui.actor_bad669': ('Invoices and Payments', '· actor   ·', '🗂️', 'Configurable interface label: · actor   ·'),
    'ui.all_invoices_3fba19': ('Invoices and Payments', 'All Invoices', '📋', 'Configurable interface label: All Invoices'),
    'ui.audit_trail_a3130e': ('Invoices and Payments', 'Audit Trail', '📜', 'Configurable interface label: Audit Trail'),
    'ui.cancel_invoice_e23661': ('Invoices and Payments', 'Cancel Invoice', '🛑', 'Configurable interface label: Cancel Invoice'),
    'ui.create_invoice_11129c': ('Invoices and Payments', 'Create Invoice', '➕', 'Configurable interface label: Create Invoice'),
    'ui.customers_ec05b2': ('Invoices and Payments', 'Customers', '👥', 'Configurable interface label: Customers'),
    'ui.deizzen_hostintel_invoice_ntotal_paid_8be399': ('Invoices and Payments', 'DEIZZEN HOSTINTEL · Invoice  \\nTotal:     · Paid:   · Balance:    \\nDu', '⚡', 'Configurable interface label: DEIZZEN HOSTINTEL · Invoice  \\nTotal:     · Paid:   · Balance:    \\nDue:'),
    'ui.draft_updated_total_ec18df': ('Invoices and Payments', 'Draft updated. Total:', '✅', 'Configurable interface label: Draft updated. Total:'),
    'ui.glyph_abacus_f11312': ('Invoices and Payments', '🧮', '🧮', 'Configurable interface label: '),
    'ui.glyph_bank_ff4835': ('Invoices and Payments', '🏦', '🏦', 'Configurable interface label: '),
    'ui.glyph_calendar_200ef7': ('Invoices and Payments', '📅', '📅', 'Configurable interface label: '),
    'ui.glyph_credit_card_43bd53': ('Invoices and Payments', '💳', '💳', 'Configurable interface label: '),
    'ui.glyph_currency_exchange_48b2ae': ('Invoices and Payments', '💱', '💱', 'Configurable interface label: '),
    'ui.glyph_heavy_plus_sign_e2a5b9': ('Invoices and Payments', '➕', '➕', 'Configurable interface label: '),
    'ui.glyph_label_29f3d9': ('Invoices and Payments', '🏷️', '🏷️', 'Configurable interface label: '),
    'ui.glyph_large_orange_circle_0cb1b6': ('Invoices and Payments', '🟠', '🟠', 'Configurable interface label: '),
    'ui.glyph_large_red_circle_78d34f': ('Invoices and Payments', '🔴', '🔴', 'Configurable interface label: '),
    'ui.glyph_no_entry_78b2b3': ('Invoices and Payments', '⛔', '⛔', 'Configurable interface label: '),
    'ui.glyph_outbox_tray_c96c4f': ('Invoices and Payments', '📤', '📤', 'Configurable interface label: '),
    'ui.glyph_receipt_633592': ('Invoices and Payments', '🧾', '🧾', 'Configurable interface label: '),
    'ui.glyph_scroll_ab67c3': ('Invoices and Payments', '📜', '📜', 'Configurable interface label: '),
    'ui.invoice_73e2d0': ('Invoices and Payments', 'Invoice', '🧾', 'Configurable interface label: Invoice'),
    'ui.invoice_customer_1fa032': ('Invoices and Payments', '· invoice   · customer   ·', '📤', 'Configurable interface label: · invoice   · customer   ·'),
    'ui.invoice_history_d76925': ('Invoices and Payments', 'Invoice History', '📜', 'Configurable interface label: Invoice History'),
    'ui.invoice_management_189b49': ('Invoices and Payments', 'Invoice Management', '🧾', 'Configurable interface label: Invoice Management'),
    'ui.issue_invoice_27e12f': ('Invoices and Payments', 'Issue Invoice', '✅', 'Configurable interface label: Issue Invoice'),
    'ui.issued_unpaid_f103ba': ('Invoices and Payments', 'Issued / Unpaid', '📤', 'Configurable interface label: Issued / Unpaid'),
    'ui.label_3ac90a': ('Invoices and Payments', '·', '👤', 'Configurable interface label: ·'),
    'ui.label_98c377': ('Invoices and Payments', '·', '🧾', 'Configurable interface label: ·'),
    'ui.label_99d467': ('Invoices and Payments', '·   ·', '👤', 'Configurable interface label: ·   ·'),
    'ui.my_invoices_3acb84': ('Invoices and Payments', 'My Invoices', '🧾', 'Configurable interface label: My Invoices'),
    'ui.overdue_6deb30': ('Invoices and Payments', 'Overdue', '🔴', 'Configurable interface label: Overdue'),
    'ui.partially_paid_b40f91': ('Invoices and Payments', 'Partially Paid', '🟠', 'Configurable interface label: Partially Paid'),
    'ui.payment_history_798936': ('Invoices and Payments', 'Payment History', '📜', 'Configurable interface label: Payment History'),
    'ui.payment_info_5523dd': ('Invoices and Payments', 'Payment Info', '💳', 'Configurable interface label: Payment Info'),
    'ui.payment_instructions_saved_administrator_s_2fcb50': ('Invoices and Payments', "Payment instructions saved from the administrator's input.", '✅', "Configurable interface label: Payment instructions saved from the administrator's input."),
    'ui.payment_proof_review_a898ee': ('Invoices and Payments', 'Payment Proof Review ( )', '📤', 'Configurable interface label: Payment Proof Review ( )'),
    'ui.payment_proofs_3e7d62': ('Invoices and Payments', 'Payment Proofs ( )', '💳', 'Configurable interface label: Payment Proofs ( )'),
    'ui.payment_records_24c209': ('Invoices and Payments', 'Payment Records', '💳', 'Configurable interface label: Payment Records'),
    'ui.pdf_preview_3e8e9b': ('Invoices and Payments', 'PDF Preview', '📕', 'Configurable interface label: PDF Preview'),
    'ui.record_payment_2024aa': ('Invoices and Payments', 'Record Payment', '💳', 'Configurable interface label: Record Payment'),
    'ui.send_customer_f1bd28': ('Invoices and Payments', 'Send to Customer', '📤', 'Configurable interface label: Send to Customer'),
    'ui.submit_payment_proof_abd54b': ('Invoices and Payments', 'Submit Payment Proof', '📤', 'Configurable interface label: Submit Payment Proof'),
    'ui.this_section_available_administrators_only_8a123e': ('Invoices and Payments', 'This section is available to administrators only.', '🔒', 'Configurable interface label: This section is available to administrators only.'),
    'ui.view_1c96e6': ('Invoices and Payments', 'View', '🧾', 'Configurable interface label: View'),
    'ui.view_draft_9fc426': ('Invoices and Payments', 'View Draft', '🧾', 'Configurable interface label: View Draft'),
    'ui.view_invoice_daf126': ('Invoices and Payments', 'View Invoice', '🧾', 'Configurable interface label: View Invoice'),
    'ui.address_bar_pass_89d035': ('Navigation and Back Buttons', 'Address-bar pass:', '🌐', 'Configurable interface label: Address-bar pass:'),
    'ui.automatic_image_scan_b5eef2': ('Navigation and Back Buttons', 'Automatic Image Scan', '⚡', 'Configurable interface label: Automatic Image Scan'),
    'ui.category_5c2d76': ('Navigation and Back Buttons', 'Category:', '📂', 'Configurable interface label: Category:'),
    'ui.cdn_hosting_3a0b84': ('Navigation and Back Buttons', 'CDN & Hosting', '☁️', 'Configurable interface label: CDN & Hosting'),
    'ui.certificate_d58169': ('Navigation and Back Buttons', 'Certificate', '🔐', 'Configurable interface label: Certificate'),
    'ui.clear_selection_4dcda5': ('Navigation and Back Buttons', 'Clear Selection', '❌', 'Configurable interface label: Clear Selection'),
    'ui.complete_report_edd057': ('Navigation and Back Buttons', 'Complete Report', '📊', 'Configurable interface label: Complete Report'),
    'ui.discover_e6b846': ('Navigation and Back Buttons', 'Discover', '🔎', 'Configurable interface label: Discover'),
    'ui.discover_selected_ceea33': ('Navigation and Back Buttons', 'Discover Selected ( )', '🔎', 'Configurable interface label: Discover Selected ( )'),
    'ui.discover_subdomains_56e0f1': ('Navigation and Back Buttons', 'Discover Subdomains', '🔎', 'Configurable interface label: Discover Subdomains'),
    'ui.dns_domain_84055d': ('Navigation and Back Buttons', 'DNS & Domain', '🧭', 'Configurable interface label: DNS & Domain'),
    'ui.dnssec_c7b526': ('Navigation and Back Buttons', 'DNSSEC', '🛡️', 'Configurable interface label: DNSSEC'),
    'ui.endpoint_must_start_ws_wss_faf4ae': ('Navigation and Back Buttons', 'Endpoint must start with ws:// or wss://.', '⚠️', 'Configurable interface label: Endpoint must start with ws:// or wss://.'),
    'ui.extracted_targets_63a043': ('Navigation and Back Buttons', 'Extracted Targets', '🎯', 'Configurable interface label: Extracted Targets'),
    'ui.full_user_menu_b57459': ('Navigation and Back Buttons', 'Full User Menu', '👥', 'Configurable interface label: Full User Menu'),
    'ui.glyph_clock_face_three_oclock_8d8757': ('Navigation and Back Buttons', '🕒', '🕒', 'Configurable interface label: '),
    'ui.glyph_pushpin_dde81c': ('Navigation and Back Buttons', '📌', '📌', 'Configurable interface label: '),
    'ui.glyph_speech_balloon_eabdd4': ('Navigation and Back Buttons', '💬', '💬', 'Configurable interface label: '),
    'ui.host_scanner_300557': ('Navigation and Back Buttons', 'Host Scanner', '🖥️', 'Configurable interface label: Host Scanner'),
    'ui.hotspot_provider_1b027c': ('Navigation and Back Buttons', 'Hotspot Provider', '🏢', 'Configurable interface label: Hotspot Provider'),
    'ui.http_https_4f588b': ('Navigation and Back Buttons', 'HTTP/HTTPS', '🌐', 'Configurable interface label: HTTP/HTTPS'),
    'ui.image_scan_history_8acbbe': ('Navigation and Back Buttons', 'Image Scan History', '🗂️', 'Configurable interface label: Image Scan History'),
    'ui.image_scan_history_c5b818': ('Navigation and Back Buttons', 'Image Scan History', '📜', 'Configurable interface label: Image Scan History'),
    'ui.ip_network_e97bd2': ('Navigation and Back Buttons', 'IP & Network', '🌍', 'Configurable interface label: IP & Network'),
    'ui.label_0a936c': ('Navigation and Back Buttons', '·', '🔎', 'Configurable interface label: ·'),
    'ui.label_85614e': ('Navigation and Back Buttons', '( )', '🖼️', 'Configurable interface label: ( )'),
    'ui.my_requests_baa40e': ('Navigation and Back Buttons', 'My Requests', '📝', 'Configurable interface label: My Requests'),
    'ui.my_requests_da972b': ('Navigation and Back Buttons', 'My Requests', '⬅️', 'Configurable interface label: My Requests'),
    'ui.new_user_request_n_1c9825': ('Navigation and Back Buttons', 'New user request\\n', '📝', 'Configurable interface label: New user request\\n'),
    'ui.performance_41fc78': ('Navigation and Back Buttons', 'Performance', '⚡', 'Configurable interface label: Performance'),
    'ui.please_type_your_request_as_1bae7c': ('Navigation and Back Buttons', 'Please type your request as one message.', '📝', 'Configurable interface label: Please type your request as one message.'),
    'ui.ports_services_b3a6f9': ('Navigation and Back Buttons', 'Ports & Services', '🚪', 'Configurable interface label: Ports & Services'),
    'ui.redirects_c5857c': ('Navigation and Back Buttons', 'Redirects', '🔗', 'Configurable interface label: Redirects'),
    'ui.reply_23899f': ('Navigation and Back Buttons', 'Reply to:', '📩', 'Configurable interface label: Reply to:'),
    'ui.request_cancelled_nothing_was_sent_c046e5': ('Navigation and Back Buttons', 'Request cancelled. Nothing was sent.', '🛑', 'Configurable interface label: Request cancelled. Nothing was sent.'),
    'ui.request_id_c57e00': ('Navigation and Back Buttons', 'Request ID:', '🗂️', 'Configurable interface label: Request ID:'),
    'ui.rescan_f606d8': ('Navigation and Back Buttons', 'Rescan', '🔄', 'Configurable interface label: Rescan'),
    'ui.scan_all_7f5490': ('Navigation and Back Buttons', 'Scan All', '🖥️', 'Configurable interface label: Scan All'),
    'ui.scan_all_d9168b': ('Navigation and Back Buttons', 'Scan All ( )', '🔎', 'Configurable interface label: Scan All ( )'),
    'ui.scan_selected_71ba1e': ('Navigation and Back Buttons', 'Scan Selected ( )', '🖥️', 'Configurable interface label: Scan Selected ( )'),
    'ui.scan_selected_cb2b6c': ('Navigation and Back Buttons', 'Scan Selected ( )', '🔍', 'Configurable interface label: Scan Selected ( )'),
    'ui.scan_this_host_6ff5fa': ('Navigation and Back Buttons', 'Scan this Host', '🖥️', 'Configurable interface label: Scan this Host'),
    'ui.scanner_settings_57c9a4': ('Navigation and Back Buttons', 'Scanner Settings', '⚙️', 'Configurable interface label: Scanner Settings'),
    'ui.security_f45eb3': ('Navigation and Back Buttons', 'Security', '🛡️', 'Configurable interface label: Security'),
    'ui.select_all_f9f98a': ('Navigation and Back Buttons', 'Select All', '☑️', 'Configurable interface label: Select All'),
    'ui.select_b4ba8d': ('Navigation and Back Buttons', 'Select', '⬜', 'Configurable interface label: Select'),
    'ui.selected_329471': ('Navigation and Back Buttons', 'Selected', '☑️', 'Configurable interface label: Selected'),
    'ui.send_request_bf1708': ('Navigation and Back Buttons', 'Send Request', '📝', 'Configurable interface label: Send Request'),
    'ui.send_websocket_endpoint_starting_ws_ccff75': ('Navigation and Back Buttons', 'Send a WebSocket endpoint starting with ws:// or wss://.', '⚠️', 'Configurable interface label: Send a WebSocket endpoint starting with ws:// or wss://.'),
    'ui.server_tech_3c4d85': ('Navigation and Back Buttons', 'Server & Tech', '🖥️', 'Configurable interface label: Server & Tech'),
    'ui.subdomains_cf87f0': ('Navigation and Back Buttons', 'Subdomains', '🔍', 'Configurable interface label: Subdomains'),
    'ui.telegram_id_8d2c6e': ('Navigation and Back Buttons', 'Telegram ID:', '🆔', 'Configurable interface label: Telegram ID:'),
    'ui.tls_certificate_75c1e0': ('Navigation and Back Buttons', 'TLS & Certificate', '🔐', 'Configurable interface label: TLS & Certificate'),
    'ui.upgrade_tls_04668c': ('Navigation and Back Buttons', 'Upgrade & TLS', '🌐', 'Configurable interface label: Upgrade & TLS'),
    'ui.upload_another_fb648a': ('Navigation and Back Buttons', 'Upload Another', '🖼️', 'Configurable interface label: Upload Another'),
    'ui.upload_image_71d33b': ('Navigation and Back Buttons', 'Upload Image', '📤', 'Configurable interface label: Upload Image'),
    'ui.username_6aab34': ('Navigation and Back Buttons', 'Username: @', '👤', 'Configurable interface label: Username: @'),
    'ui.view_full_report_c9ebc9': ('Navigation and Back Buttons', 'View Full Report', '📜', 'Configurable interface label: View Full Report'),
    'ui.back_section_77b9f6': ('Notifications', 'Back to Section', '👤', 'Configurable interface label: Back to Section'),
    'ui.filter_unread_795c88': ('Notifications', 'Filter Unread', '🔎', 'Configurable interface label: Filter Unread'),
    'ui.glyph_bell_6093f9': ('Notifications', '🔔', '🔔', 'Configurable interface label: '),
    'ui.mark_all_as_read_8de79e': ('Notifications', 'Mark All as Read', '✅', 'Configurable interface label: Mark All as Read'),
    'ui.mark_as_read_241687': ('Notifications', 'Mark as Read', '✅', 'Configurable interface label: Mark as Read'),
    'ui.open_related_record_5d9a29': ('Notifications', 'Open Related Record', '🔗', 'Configurable interface label: Open Related Record'),
    'ui.show_all_e1b889': ('Notifications', 'Show All', '✅', 'Configurable interface label: Show All'),
    'ui.view_all_notifications_a0d990': ('Notifications', 'View All Notifications', '📋', 'Configurable interface label: View All Notifications'),
    'ui.add_schedule_50a654': ('Reporting & Analytics', 'Add Schedule', '➕', 'Configurable interface label: Add Schedule'),
    'ui.analytics_dashboard_7e2b4d': ('Reporting & Analytics', 'Analytics Dashboard', '📊', 'Configurable interface label: Analytics Dashboard'),
    'ui.captions_a53052': ('Reporting & Analytics', 'Captions:', '🏷️', 'Configurable interface label: Captions:'),
    'ui.confirm_delete_a5966c': ('Reporting & Analytics', 'Confirm Delete', '🗑️', 'Configurable interface label: Confirm Delete'),
    'ui.continue_layout_3b76e6': ('Reporting & Analytics', 'Continue to Layout', '➡️', 'Configurable interface label: Continue to Layout'),
    'ui.delete_7e639f': ('Reporting & Analytics', 'Delete', '🗑️', 'Configurable interface label: Delete'),
    'ui.detailed_2875ef': ('Reporting & Analytics', 'Detailed', '🔹', 'Configurable interface label: Detailed'),
    'ui.edit_d7a706': ('Reporting & Analytics', 'Edit', '✏️', 'Configurable interface label: Edit'),
    'ui.evidence_detail_a0e4d8': ('Reporting & Analytics', 'Evidence Detail', '👁️', 'Configurable interface label: Evidence Detail'),
    'ui.evidence_images_a91599': ('Reporting & Analytics', 'Evidence images:', '🖼️', 'Configurable interface label: Evidence images:'),
    'ui.export_management_3e1754': ('Reporting & Analytics', 'Export Management', '📤', 'Configurable interface label: Export Management'),
    'ui.generate_report_b34b97': ('Reporting & Analytics', 'Generate Report', '✅', 'Configurable interface label: Generate Report'),
    'ui.glyph_file_cabinet_a0d1e7': ('Reporting & Analytics', '🗄️', '🗄️', 'Configurable interface label: '),
    'ui.glyph_input_symbol_for_numbers_53fc8d': ('Reporting & Analytics', '🔢', '🔢', 'Configurable interface label: '),
    'ui.glyph_satellite_5fbd2b': ('Reporting & Analytics', '🛰️', '🛰️', 'Configurable interface label: '),
    'ui.glyph_spiral_calendar_pad_07d246': ('Reporting & Analytics', '🗓️', '🗓️', 'Configurable interface label: '),
    'ui.layout_ba7f92': ('Reporting & Analytics', 'Layout:', '📐', 'Configurable interface label: Layout:'),
    'ui.open_image_scan_babb27': ('Reporting & Analytics', 'Open Image Scan', '🖼️', 'Configurable interface label: Open Image Scan'),
    'ui.references_120a37': ('Reporting & Analytics', 'References:', '🆔', 'Configurable interface label: References:'),
    'ui.report_archive_569898': ('Reporting & Analytics', 'Report Archive', '🗄️', 'Configurable interface label: Report Archive'),
    'ui.scan_statistics_cf92c9': ('Reporting & Analytics', 'Scan Statistics', '🔢', 'Configurable interface label: Scan Statistics'),
    'ui.scheduled_report_saved_d844b4': ('Reporting & Analytics', 'Scheduled report saved:', '✅', 'Configurable interface label: Scheduled report saved:'),
    'ui.scheduled_report_updated_bc3c59': ('Reporting & Analytics', 'Scheduled report updated:', '✅', 'Configurable interface label: Scheduled report updated:'),
    'ui.search_evidence_c204a9': ('Reporting & Analytics', 'Search Evidence', '🔍', 'Configurable interface label: Search Evidence'),
    'ui.tables_5927cc': ('Reporting & Analytics', 'Tables:', '📋', 'Configurable interface label: Tables:'),
    'ui.timestamps_8f84f5': ('Reporting & Analytics', 'Timestamps:', '🕒', 'Configurable interface label: Timestamps:'),
    'ui.user_activity_analytics_98e82d': ('Reporting & Analytics', 'User Activity Analytics', '👥', 'Configurable interface label: User Activity Analytics'),
    'ui.view_image_d93f74': ('Reporting & Analytics', 'View Image', '🖼️', 'Configurable interface label: View Image'),
    'ui.xlsx_0ca926': ('Reporting & Analytics', 'XLSX', '📗', 'Configurable interface label: XLSX'),
    'ui.all_bulk_operations_acc8eb': ('Scan & Operations', 'All Bulk Operations', '📦', 'Configurable interface label: All Bulk Operations'),
    'ui.all_scans_1e5a31': ('Scan & Operations', 'All Scans', '📋', 'Configurable interface label: All Scans'),
    'ui.bulk_operations_39aa59': ('Scan & Operations', 'Bulk Operations', '📦', 'Configurable interface label: Bulk Operations'),
    'ui.glyph_anticlockwise_downwards_and_upwards_ope_f7ff7b': ('Scan & Operations', '🔄', '🔄', 'Configurable interface label: '),
    'ui.glyph_chart_with_upwards_trend_c69df3': ('Scan & Operations', '📈', '📈', 'Configurable interface label: '),
    'ui.glyph_stethoscope_a63e12': ('Scan & Operations', '🩺', '🩺', 'Configurable interface label: '),
    'ui.label_260375': ('Scan & Operations', '·', '🖥️', 'Configurable interface label: ·'),
    'ui.label_7651d7': ('Scan & Operations', '·', '📦', 'Configurable interface label: ·'),
    'ui.operation_failures_caf787': ('Scan & Operations', 'Operation Failures', '🛠️', 'Configurable interface label: Operation Failures'),
    'ui.recent_system_events_444959': ('Scan & Operations', 'Recent System Events', '📜', 'Configurable interface label: Recent System Events'),
    'ui.resolve_all_open_alerts_65caa8': ('Scan & Operations', 'Resolve All Open Alerts', '✅', 'Configurable interface label: Resolve All Open Alerts'),
    'ui.retry_scan_a68b96': ('Scan & Operations', 'Retry Scan', '🔁', 'Configurable interface label: Retry Scan'),
    'ui.scan_list_cc4fd3': ('Scan & Operations', 'Scan List', '📋', 'Configurable interface label: Scan List'),
    'ui.service_health_84abe9': ('Scan & Operations', 'Service Health', '🩺', 'Configurable interface label: Service Health'),
    'ui.system_activity_summary_45639c': ('Scan & Operations', 'System Activity Summary', '📊', 'Configurable interface label: System Activity Summary'),
    'ui.system_alerts_508b1b': ('Scan & Operations', 'System Alerts', '🧩', 'Configurable interface label: System Alerts'),
    'ui.system_events_e56ac1': ('Scan & Operations', 'System Events', '📜', 'Configurable interface label: System Events'),
    'ui.system_overview_44e45a': ('Scan & Operations', 'System Overview', '📊', 'Configurable interface label: System Overview'),
    'ui.view_queued_scan_6c36ec': ('Scan & Operations', 'View Queued Scan', '🖥️', 'Configurable interface label: View Queued Scan'),
    'ui.view_scan_f08d3a': ('Scan & Operations', 'View Scan', '🖥️', 'Configurable interface label: View Scan'),
    'ui.worker_management_95769c': ('Scan & Operations', 'Worker Management', '👷', 'Configurable interface label: Worker Management'),
    'ui.access_not_allowed_81a42b': ('Scanner Tools', 'Access not allowed:', '⛔', 'Configurable interface label: Access not allowed:'),
    'ui.additional_host_finding_e491eb': ('Scanner Tools', 'ADDITIONAL HOST FINDING', '⚠️', 'Configurable interface label: ADDITIONAL HOST FINDING'),
    'ui.all_candidates_0fcf1e': ('Scanner Tools', 'All Candidates', '📋', 'Configurable interface label: All Candidates'),
    'ui.confirm_import_total_accepted_a1d69d': ('Scanner Tools', 'Confirm Import (  total ·   accepted)', '✅', 'Configurable interface label: Confirm Import (  total ·   accepted)'),
    'ui.current_activity_64afa9': ('Scanner Tools', 'Current activity:', '🔎', 'Configurable interface label: Current activity:'),
    'ui.discover_imported_domains_7b9583': ('Scanner Tools', 'Discover Imported Domains', '🔎', 'Configurable interface label: Discover Imported Domains'),
    'ui.engines_b270a5': ('Scanner Tools', 'Engines', '🧰', 'Configurable interface label: Engines'),
    'ui.file_could_not_downloaded_telegram_009bb1': ('Scanner Tools', 'The file could not be downloaded from Telegram. Try again.', '⚠️', 'Configurable interface label: The file could not be downloaded from Telegram. Try again.'),
    'ui.file_too_large_maximum_kb_78754c': ('Scanner Tools', 'The file is too large. Maximum is   KB.', '⚠️', 'Configurable interface label: The file is too large. Maximum is   KB.'),
    'ui.glyph_clipboard_acb0f4': ('Scanner Tools', '📋', '📋', 'Configurable interface label: '),
    'ui.glyph_earth_globe_europe_africa_757ce7': ('Scanner Tools', '🌍', '🌍', 'Configurable interface label: '),
    'ui.glyph_high_voltage_sign_e840bd': ('Scanner Tools', '⚡', '⚡', 'Configurable interface label: '),
    'ui.glyph_large_yellow_circle_59425b': ('Scanner Tools', '🟡', '🟡', 'Configurable interface label: '),
    'ui.glyph_link_symbol_02dcd8': ('Scanner Tools', '🔗', '🔗', 'Configurable interface label: '),
    'ui.glyph_medium_white_circle_ab075e': ('Scanner Tools', '⚪', '⚪', 'Configurable interface label: '),
    'ui.glyph_octagonal_sign_dfcd6a': ('Scanner Tools', '🛑', '🛑', 'Configurable interface label: '),
    'ui.glyph_office_building_28effe': ('Scanner Tools', '🏢', '🏢', 'Configurable interface label: '),
    'ui.history_d22951': ('Scanner Tools', 'History', '🗂️', 'Configurable interface label: History'),
    'ui.import_domains_subdomain_discovery_4612da': ('Scanner Tools', 'Import Domains for Subdomain Discovery', '🔎', 'Configurable interface label: Import Domains for Subdomain Discovery'),
    'ui.import_history_ce6ca5': ('Scanner Tools', 'Import History', '🗂️', 'Configurable interface label: Import History'),
    'ui.import_hosts_host_scanner_0d78fd': ('Scanner Tools', 'Import Hosts for Host Scanner', '🖥️', 'Configurable interface label: Import Hosts for Host Scanner'),
    'ui.inconclusive_affc30': ('Scanner Tools', 'Inconclusive (', '🟠', 'Configurable interface label: Inconclusive ('),
    'ui.inspect_all_verified_max_924580': ('Scanner Tools', 'Inspect All Verified (max', '🔎', 'Configurable interface label: Inspect All Verified (max'),
    'ui.label_80d9ed': ('Scanner Tools', '·   ·', '📥', 'Configurable interface label: ·   ·'),
    'ui.label_aa7dbe': ('Scanner Tools', '·', '📋', 'Configurable interface label: ·'),
    'ui.last_inspection_report_313a00': ('Scanner Tools', 'Last Inspection Report', '📑', 'Configurable interface label: Last Inspection Report'),
    'ui.network_intelligence_0e44d2': ('Scanner Tools', 'Network Intelligence', '🧠', 'Configurable interface label: Network Intelligence'),
    'ui.new_discovery_fd7b23': ('Scanner Tools', 'New Discovery', '🔄', 'Configurable interface label: New Discovery'),
    'ui.overview_d6d6f3': ('Scanner Tools', 'Overview', '🌐', 'Configurable interface label: Overview'),
    'ui.pdf_6a6c02': ('Scanner Tools', 'PDF', '📥', 'Configurable interface label: PDF'),
    'ui.portal_633a18': ('Scanner Tools', 'Portal', '🛡️', 'Configurable interface label: Portal'),
    'ui.provider_b16e5e': ('Scanner Tools', 'Provider', '🏢', 'Configurable interface label: Provider'),
    'ui.recommendation_further_investigation_recommended_efb275': ('Scanner Tools', 'Recommendation: Further investigation is recommended.', '🔎', 'Configurable interface label: Recommendation: Further investigation is recommended.'),
    'ui.relationships_5f0a32': ('Scanner Tools', 'Relationships', '🔗', 'Configurable interface label: Relationships'),
    'ui.resources_f111db': ('Scanner Tools', 'Resources', '📡', 'Configurable interface label: Resources'),
    'ui.reverse_dns_e5fe6d': ('Scanner Tools', 'Reverse DNS', '🔄', 'Configurable interface label: Reverse DNS'),
    'ui.run_host_scan_7853b6': ('Scanner Tools', 'Run Host Scan', '🔍', 'Configurable interface label: Run Host Scan'),
    'ui.scan_imported_hosts_a2f3de': ('Scanner Tools', 'Scan Imported Hosts', '🚀', 'Configurable interface label: Scan Imported Hosts'),
    'ui.scan_results_4b0589': ('Scanner Tools', 'Scan Results', '📊', 'Configurable interface label: Scan Results'),
    'ui.try_another_domain_1ac139': ('Scanner Tools', 'Try Another Domain', '🔄', 'Configurable interface label: Try Another Domain'),
    'ui.view_imported_items_368812': ('Scanner Tools', 'View Imported Items', '📋', 'Configurable interface label: View Imported Items'),
    'ui.working_limited_6a7cd6': ('Scanner Tools', 'Working · Limited (', '🟦', 'Configurable interface label: Working · Limited ('),
    'ui.compare_46eb83': ('Source Registry', 'Compare #', '👁️', 'Configurable interface label: Compare #'),
    'ui.dismiss_3e58ba': ('Source Registry', 'Dismiss', '✅', 'Configurable interface label: Dismiss'),
    'ui.duplicate_records_b5bb49': ('Source Registry', 'Duplicate Records', '🧩', 'Configurable interface label: Duplicate Records'),
    'ui.duplicates_26c683': ('Source Registry', 'Duplicates', '🧩', 'Configurable interface label: Duplicates'),
    'ui.find_duplicates_519df8': ('Source Registry', 'Find Duplicates', '🧩', 'Configurable interface label: Find Duplicates'),
    'ui.glyph_clock_face_four_oclock_ac3102': ('Source Registry', '🕓', '🕓', 'Configurable interface label: '),
    'ui.glyph_dna_double_helix_e9ba6d': ('Source Registry', '🧬', '🧬', 'Configurable interface label: '),
    'ui.glyph_jigsaw_puzzle_piece_0aa4d6': ('Source Registry', '🧩', '🧩', 'Configurable interface label: '),
    'ui.glyph_lock_9a5903': ('Source Registry', '🔒', '🔒', 'Configurable interface label: '),
    'ui.merge_into_9fcac2': ('Source Registry', 'Merge #  into #', '🔗', 'Configurable interface label: Merge #  into #'),
    'ui.name_da1257': ('Source Registry', 'Name', '🔤', 'Configurable interface label: Name'),
    'ui.newest_37cf7e': ('Source Registry', 'Newest', '🆕', 'Configurable interface label: Newest'),
    'ui.oldest_462592': ('Source Registry', 'Oldest', '🕰️', 'Configurable interface label: Oldest'),
    'ui.registry_27dae2': ('Source Registry', 'Registry', '🗄️', 'Configurable interface label: Registry'),
    'ui.add_364889': ('System Administration', 'Add', '➕', 'Configurable interface label: Add'),
    'ui.add_mapping_c75c97': ('System Administration', 'Add Mapping', '➕', 'Configurable interface label: Add Mapping'),
    'ui.admin_control_center_n_6d776c': ('System Administration', 'ADMIN CONTROL CENTER\\n', '👑', 'Configurable interface label: ADMIN CONTROL CENTER\\n'),
    'ui.administrator_notifications_252955': ('System Administration', 'Administrator Notifications', '🛡️', 'Configurable interface label: Administrator Notifications'),
    'ui.all_mappings_f1faaf': ('System Administration', 'All Mappings', '📚', 'Configurable interface label: All Mappings'),
    'ui.announcement_saved_49da39': ('System Administration', 'Announcement saved:', '✅', 'Configurable interface label: Announcement saved:'),
    'ui.audit_logs_cf5fd5': ('System Administration', 'Audit Logs', '📜', 'Configurable interface label: Audit Logs'),
    'ui.backup_recovery_fad7ad': ('System Administration', 'Backup & Recovery', '💾', 'Configurable interface label: Backup & Recovery'),
    'ui.categories_c76f1d': ('System Administration', 'Categories', '🗂️', 'Configurable interface label: Categories'),
    'ui.change_history_47754d': ('System Administration', 'Change History', '📜', 'Configurable interface label: Change History'),
    'ui.clean_2d12cf': ('System Administration', 'Clean   ( )', '🧹', 'Configurable interface label: Clean   ( )'),
    'ui.confirm_restore_5d8dd9': ('System Administration', 'Confirm Restore', '✅', 'Configurable interface label: Confirm Restore'),
    'ui.create_backup_36cdba': ('System Administration', 'Create Backup', '➕', 'Configurable interface label: Create Backup'),
    'ui.data_retention_b14a7f': ('System Administration', 'Data Retention', '🧹', 'Configurable interface label: Data Retention'),
    'ui.database_diagnostics_f12e32': ('System Administration', 'Database Diagnostics', '🗄️', 'Configurable interface label: Database Diagnostics'),
    'ui.database_management_41e940': ('System Administration', 'Database Management', '🗄️', 'Configurable interface label: Database Management'),
    'ui.deactivate_70707d': ('System Administration', 'Deactivate', '⏸️', 'Configurable interface label: Deactivate'),
    'ui.delivery_history_0ecb63': ('System Administration', 'Delivery History', '📬', 'Configurable interface label: Delivery History'),
    'ui.disable_e80658': ('System Administration', 'Disable', '🟢', 'Configurable interface label: Disable'),
    'ui.download_108f02': ('System Administration', 'Download', '📥', 'Configurable interface label: Download'),
    'ui.edit_description_effeda': ('System Administration', 'Edit Description', '📝', 'Configurable interface label: Edit Description'),
    'ui.edit_emoji_e85b46': ('System Administration', 'Edit Emoji', '✏️', 'Configurable interface label: Edit Emoji'),
    'ui.edit_label_b16293': ('System Administration', 'Edit Label', '🏷️', 'Configurable interface label: Edit Label'),
    'ui.emoji_management_3abe78': ('System Administration', 'Emoji Management', '😀', 'Configurable interface label: Emoji Management'),
    'ui.emoji_management_f75ae0': ('System Administration', 'Emoji Management', '🔙', 'Configurable interface label: Emoji Management'),
    'ui.enable_1833aa': ('System Administration', 'Enable', '⚪', 'Configurable interface label: Enable'),
    'ui.failed_operations_1da5fe': ('System Administration', 'Failed Operations', '🛠️', 'Configurable interface label: Failed Operations'),
    'ui.general_configuration_157ae6': ('System Administration', 'General Configuration', '⚙️', 'Configurable interface label: General Configuration'),
    'ui.glyph_brain_b06719': ('System Administration', '🧠', '🧠', 'Configurable interface label: '),
    'ui.glyph_brick_2a8f7e': ('System Administration', '🧱', '🧱', 'Configurable interface label: '),
    'ui.glyph_cheering_megaphone_2058e1': ('System Administration', '📣', '📣', 'Configurable interface label: '),
    'ui.glyph_direct_hit_ee3533': ('System Administration', '🎯', '🎯', 'Configurable interface label: '),
    'ui.glyph_eye_19afd5': ('System Administration', '👁️', '👁️', 'Configurable interface label: '),
    'ui.glyph_fire_d8f26c': ('System Administration', '🔥', '🔥', 'Configurable interface label: '),
    'ui.glyph_large_blue_square_0da72e': ('System Administration', '🟦', '🟦', 'Configurable interface label: '),
    'ui.glyph_microscope_a4b7cd': ('System Administration', '🔬', '🔬', 'Configurable interface label: '),
    'ui.glyph_pencil_def78f': ('System Administration', '✏️', '✏️', 'Configurable interface label: '),
    'ui.glyph_shield_6e1910': ('System Administration', '🛡️', '🛡️', 'Configurable interface label: '),
    'ui.glyph_warning_sign_76e163': ('System Administration', '⚠️', '⚠️', 'Configurable interface label: '),
    'ui.glyph_white_large_square_5495b3': ('System Administration', '⬜', '⬜', 'Configurable interface label: '),
    'ui.glyph_white_medium_star_eaff63': ('System Administration', '⭐', '⭐', 'Configurable interface label: '),
    'ui.inconclusive_d762da': ('System Administration', 'Inconclusive', '🟠', 'Configurable interface label: Inconclusive'),
    'ui.inspect_stale_scans_1a78e2': ('System Administration', 'Inspect Stale Scans', '🔎', 'Configurable interface label: Inspect Stale Scans'),
    'ui.maintenance_recovery_de50e1': ('System Administration', 'Maintenance & Recovery', '🛠️', 'Configurable interface label: Maintenance & Recovery'),
    'ui.mapping_history_b3b206': ('System Administration', 'Mapping History', '📜', 'Configurable interface label: Mapping History'),
    'ui.mark_stale_scans_interrupted_confirm_373ac4': ('System Administration', 'Mark Stale Scans Interrupted (confirm)', '🛠️', 'Configurable interface label: Mark Stale Scans Interrupted (confirm)'),
    'ui.mark_stale_workers_offline_confirm_591552': ('System Administration', 'Mark Stale Workers OFFLINE (confirm)', '🛠️', 'Configurable interface label: Mark Stale Workers OFFLINE (confirm)'),
    'ui.n_n_n_n_powered_247317': ('System Administration', '\\n\\n \\n\\n⚡ POWERED BY DEIZZEN 001', '📣', 'Configurable interface label: \\n\\n \\n\\n⚡ POWERED BY DEIZZEN 001'),
    'ui.new_announcement_402e9b': ('System Administration', 'New Announcement', '➕', 'Configurable interface label: New Announcement'),
    'ui.notification_templates_7bcf71': ('System Administration', 'Notification Templates', '📝', 'Configurable interface label: Notification Templates'),
    'ui.powered_deizen_001_a1b45e': ('System Administration', 'POWERED BY DEIZEN 001', '⚡', 'Configurable interface label: POWERED BY DEIZEN 001'),
    'ui.preview_all_eligible_cleanup_e7df51': ('System Administration', 'Preview All Eligible Cleanup', '🧹', 'Configurable interface label: Preview All Eligible Cleanup'),
    'ui.preview_cleanup_31a4e1': ('System Administration', 'Preview cleanup ·', '🧹', 'Configurable interface label: Preview cleanup ·'),
    'ui.preview_interface_33cb72': ('System Administration', 'Preview Interface', '👁️', 'Configurable interface label: Preview Interface'),
    'ui.provider_integrations_ad8c4a': ('System Administration', 'Provider Integrations', '🔗', 'Configurable interface label: Provider Integrations'),
    'ui.qualified_priority_1c7541': ('System Administration', 'Qualified priority', '🔥', 'Configurable interface label: Qualified priority'),
    'ui.queue_job_diagnostics_832876': ('System Administration', 'Queue & Job Diagnostics', '🩺', 'Configurable interface label: Queue & Job Diagnostics'),
    'ui.rejected_not_working_10d260': ('System Administration', 'Rejected / not working', '❌', 'Configurable interface label: Rejected / not working'),
    'ui.restore_7a1dd7': ('System Administration', 'Restore', '♻️', 'Configurable interface label: Restore'),
    'ui.search_f8298a': ('System Administration', 'Search', '🔍', 'Configurable interface label: Search'),
    'ui.security_access_policies_25e373': ('System Administration', 'Security & Access Policies', '🔐', 'Configurable interface label: Security & Access Policies'),
    'ui.send_users_a736c0': ('System Administration', 'Send to Users', '📨', 'Configurable interface label: Send to Users'),
    'ui.setting_saved_e8ed0f': ('System Administration', 'Setting saved:', '✅', 'Configurable interface label: Setting saved:'),
    'ui.storage_check_39b608': ('System Administration', 'Storage Check', '💽', 'Configurable interface label: Storage Check'),
    'ui.system_announcements_a1e2dd': ('System Administration', 'System Announcements', '📣', 'Configurable interface label: System Announcements'),
    'ui.test_connection_203e38': ('System Administration', 'Test Connection', '🔌', 'Configurable interface label: Test Connection'),
    'ui.under_review_308a6d': ('System Administration', '| Under review', '🔍', 'Configurable interface label: | Under review'),
    'ui.user_notification_policies_4fedd6': ('System Administration', 'User Notification Policies', '👥', 'Configurable interface label: User Notification Policies'),
    'ui.validate_mappings_9cf968': ('System Administration', 'Validate Mappings', '✅', 'Configurable interface label: Validate Mappings'),
    'ui.verified_working_584c8a': ('System Administration', 'Verified working', '⭐', 'Configurable interface label: Verified working'),
    'ui.verify_6b87d9': ('System Administration', 'Verify', '🔍', 'Configurable interface label: Verify'),
    'ui.worker_recovery_558a13': ('System Administration', 'Worker Recovery', '👷', 'Configurable interface label: Worker Recovery'),
    'ui.working_limited_evidence_49426d': ('System Administration', 'Working — limited evidence', '🟦', 'Configurable interface label: Working — limited evidence'),
    'ui.admin_control_center_4164e4': ('User Panel', 'ADMIN CONTROL CENTER', '👑', 'Configurable interface label: ADMIN CONTROL CENTER'),
    'ui.admin_d07b0b': ('User Panel', 'Admin:', '👤', 'Configurable interface label: Admin:'),
    'ui.administrator_access_only_84def4': ('User Panel', 'Administrator access only.', '🔐', 'Configurable interface label: Administrator access only.'),
    'ui.all_administrative_actions_recorded_f2d035': ('User Panel', 'All administrative actions are recorded.', '📋', 'Configurable interface label: All administrative actions are recorded.'),
    'ui.automatic_scan_7ef1fb': ('User Panel', 'Automatic Scan', '⚡', 'Configurable interface label: Automatic Scan'),
    'ui.bulk_scan_5809a1': ('User Panel', 'Bulk Scan', '📦', 'Configurable interface label: Bulk Scan'),
    'ui.call_de578b': ('User Panel', 'Call', '📞', 'Configurable interface label: Call'),
    'ui.contact_8bff57': ('User Panel', 'Contact:', '📩', 'Configurable interface label: Contact:'),
    'ui.contact_admin_a6aaf2': ('User Panel', 'Contact Admin →', '📩', 'Configurable interface label: Contact Admin →'),
    'ui.contact_ec54aa': ('User Panel', 'Contact →', '📩', 'Configurable interface label: Contact →'),
    'ui.custom_scan_d2b135': ('User Panel', 'Custom Scan', '🎛️', 'Configurable interface label: Custom Scan'),
    'ui.deizzen_system_online_1ff06a': ('User Panel', 'DEIZZEN SYSTEM ONLINE', '🟢', 'Configurable interface label: DEIZZEN SYSTEM ONLINE'),
    'ui.discoveries_image_scans_reports_f4afc2': ('User Panel', 'discoveries · 🖼️   image scans · 📄   reports', '🔎', 'Configurable interface label: discoveries · 🖼️   image scans · 📄   reports'),
    'ui.dns_intelligence_83b09b': ('User Panel', 'DNS Intelligence', '🧭', 'Configurable interface label: DNS Intelligence'),
    'ui.dns_network_intelligence_d4a817': ('User Panel', 'DNS and network intelligence', '🌐', 'Configurable interface label: DNS and network intelligence'),
    'ui.domain_hostname_url_ip_address_2a770e': ('User Panel', 'Domain, hostname, URL or IP address.', '🔎', 'Configurable interface label: Domain, hostname, URL or IP address.'),
    'ui.emergency_lockdown_55dbc7': ('User Panel', 'EMERGENCY LOCKDOWN', '🔴', 'Configurable interface label: EMERGENCY LOCKDOWN'),
    'ui.example_example_org_d23342': ('User Panel', 'Example: example.org', '💡', 'Configurable interface label: Example: example.org'),
    'ui.excel_11eb15': ('User Panel', 'Excel', '📗', 'Configurable interface label: Excel'),
    'ui.export_history_excel_a2ea76': ('User Panel', 'Export History (Excel)', '📗', 'Configurable interface label: Export History (Excel)'),
    'ui.glyph_bar_chart_f63294': ('User Panel', '📊', '📊', 'Configurable interface label: '),
    'ui.glyph_black_question_mark_ornament_a7c1b8': ('User Panel', '❓', '❓', 'Configurable interface label: '),
    'ui.glyph_blue_heart_14a648': ('User Panel', '💙', '💙', 'Configurable interface label: '),
    'ui.glyph_bust_in_silhouette_ec12ea': ('User Panel', '👤', '👤', 'Configurable interface label: '),
    'ui.glyph_card_index_dividers_e82c39': ('User Panel', '🗂️', '🗂️', 'Configurable interface label: '),
    'ui.glyph_control_knobs_9a013e': ('User Panel', '🎛️', '🎛️', 'Configurable interface label: '),
    'ui.glyph_crown_798373': ('User Panel', '👑', '👑', 'Configurable interface label: '),
    'ui.glyph_desktop_computer_716bbe': ('User Panel', '🖥️', '🖥️', 'Configurable interface label: '),
    'ui.glyph_electric_plug_a642b7': ('User Panel', '🔌', '🔌', 'Configurable interface label: '),
    'ui.glyph_frame_with_picture_91a642': ('User Panel', '🖼️', '🖼️', 'Configurable interface label: '),
    'ui.glyph_gear_0de6be': ('User Panel', '⚙️', '⚙️', 'Configurable interface label: '),
    'ui.glyph_globe_with_meridians_c21061': ('User Panel', '🌐', '🌐', 'Configurable interface label: '),
    'ui.glyph_house_building_9e0036': ('User Panel', '🏠', '🏠', 'Configurable interface label: '),
    'ui.glyph_inbox_tray_c7c7f3': ('User Panel', '📥', '📥', 'Configurable interface label: '),
    'ui.glyph_left_pointing_magnifying_glass_4019c4': ('User Panel', '🔍', '🔍', 'Configurable interface label: '),
    'ui.glyph_memo_edc472': ('User Panel', '📝', '📝', 'Configurable interface label: '),
    'ui.glyph_open_file_folder_ccb8de': ('User Panel', '📂', '📂', 'Configurable interface label: '),
    'ui.glyph_package_221887': ('User Panel', '📦', '📦', 'Configurable interface label: '),
    'ui.glyph_right_pointing_magnifying_glass_032312': ('User Panel', '🔎', '🔎', 'Configurable interface label: '),
    'ui.glyph_satellite_antenna_dd0270': ('User Panel', '📡', '📡', 'Configurable interface label: '),
    'ui.glyph_telephone_receiver_72215e': ('User Panel', '📞', '📞', 'Configurable interface label: '),
    'ui.good_afternoon_281cb7': ('User Panel', 'Good afternoon', '🌤️', 'Configurable interface label: Good afternoon'),
    'ui.good_evening_1dfd2c': ('User Panel', 'Good evening', '🌙', 'Configurable interface label: Good evening'),
    'ui.good_morning_f6d1cf': ('User Panel', 'Good morning', '☀️', 'Configurable interface label: Good morning'),
    'ui.host_domain_scanning_3f71fd': ('User Panel', 'Host and domain scanning', '🔎', 'Configurable interface label: Host and domain scanning'),
    'ui.http_analysis_f7b2c1': ('User Panel', 'HTTP Analysis', '🌐', 'Configurable interface label: HTTP Analysis'),
    'ui.image_scans_reports_81e982': ('User Panel', 'image scans · 📄   reports', '🖼️', 'Configurable interface label: image scans · 📄   reports'),
    'ui.ip_hosting_f83377': ('User Panel', 'IP & Hosting', '🌍', 'Configurable interface label: IP & Hosting'),
    'ui.name_b36a79': ('User Panel', 'Name:', '🏷️', 'Configurable interface label: Name:'),
    'ui.new_registration_request_n_7d3008': ('User Panel', 'New registration request\\n', '📝', 'Configurable interface label: New registration request\\n'),
    'ui.pdf_661174': ('User Panel', 'PDF', '📕', 'Configurable interface label: PDF'),
    'ui.reject_9ca17c': ('User Panel', 'Reject', '❌', 'Configurable interface label: Reject'),
    'ui.run_custom_scan_682d34': ('User Panel', 'Run Custom Scan', '🔄', 'Configurable interface label: Run Custom Scan'),
    'ui.scan_history_c3cc36': ('User Panel', 'Scan History', '🗂️', 'Configurable interface label: Scan History'),
    'ui.scans_discoveries_image_scans_reports_798367': ('User Panel', 'scans · 🔎   discoveries · 🖼️   image scans · 📄   reports', '🖥️', 'Configurable interface label: scans · 🔎   discoveries · 🖼️   image scans · 📄   reports'),
    'ui.server_identification_ebe955': ('User Panel', 'Server Identification', '🖥️', 'Configurable interface label: Server Identification'),
    'ui.status_unknown_03691c': ('User Panel', 'STATUS UNKNOWN', '⚪', 'Configurable interface label: STATUS UNKNOWN'),
    'ui.subdomain_discovery_a4eb6d': ('User Panel', 'Subdomain Discovery', '🔍', 'Configurable interface label: Subdomain Discovery'),
    'ui.subdomain_discovery_d83260': ('User Panel', 'Subdomain Discovery', '🔎', 'Configurable interface label: Subdomain Discovery'),
    'ui.technology_hosting_detection_13218b': ('User Panel', 'Technology and hosting detection', '⚙️', 'Configurable interface label: Technology and hosting detection'),
    'ui.telegram_f52820': ('User Panel', 'Telegram', '✈️', 'Configurable interface label: Telegram'),
    'ui.thank_you_your_patience_you_2a7e15': ('User Panel', "Thank you for your patience. You'll be notified when access is approve", '⏳', "Configurable interface label: Thank you for your patience. You'll be notified when access is approved.\\n\\n"),
    'ui.thank_you_your_patience_you_bb638f': ('User Panel', "Thank you for your patience. You'll be notified when access is approve", '⏳', "Configurable interface label: Thank you for your patience. You'll be notified when access is approved."),
    'ui.then_send_domain_hostname_url_e04c22': ('User Panel', 'Then send a domain, hostname, URL or IP address.', '🔎', 'Configurable interface label: Then send a domain, hostname, URL or IP address.'),
    'ui.use_send_request_reach_administrator_6795a8': ('User Panel', 'Use Send Request to reach the administrator.', '📝', 'Configurable interface label: Use Send Request to reach the administrator.'),
    'ui.user_panel_deizzen_hostintel_user_781ab7': ('User Panel', 'USER PANEL · DEIZZEN HOSTINTEL · USER ACCESS', '👤', 'Configurable interface label: USER PANEL · DEIZZEN HOSTINTEL · USER ACCESS'),
    'ui.web_security_tls_inspection_a82989': ('User Panel', 'Web security and TLS inspection', '🛡️', 'Configurable interface label: Web security and TLS inspection'),
    'ui.welcome_deizzen_hostintel_23b1cb': ('User Panel', 'Welcome to DEIZZEN HOSTINTEL.', '⚡', 'Configurable interface label: Welcome to DEIZZEN HOSTINTEL.'),
    'ui.whatsapp_a30a2d': ('User Panel', 'WhatsApp', '💬', 'Configurable interface label: WhatsApp'),
    'ui.your_access_has_been_restricted_ddf2d0': ('User Panel', 'Your access has been restricted.\\n', '🚫', 'Configurable interface label: Your access has been restricted.\\n'),
    'ui.your_access_request_has_been_73d4f2': ('User Panel', 'Your access request has been received!\\n\\n', '💙', 'Configurable interface label: Your access request has been received!\\n\\n'),
    'ui.your_access_request_has_been_f38348': ('User Panel', 'Your access request has been received!', '💙', 'Configurable interface label: Your access request has been received!'),
    'ui.your_host_intelligence_assistant_ready_15a6c9': ('User Panel', 'Your host intelligence assistant is ready.', '🌐', 'Configurable interface label: Your host intelligence assistant is ready.'),
    'ui.access_permissions_23cf0b': ('Users & Access', 'Access & Permissions', '🔐', 'Configurable interface label: Access & Permissions'),
    'ui.activity_9c239a': ('Users & Access', 'Activity', '🗂️', 'Configurable interface label: Activity'),
    'ui.add_administrator_56c5e8': ('Users & Access', 'Add Administrator', '➕', 'Configurable interface label: Add Administrator'),
    'ui.administrator_history_c1cd27': ('Users & Access', 'Administrator History', '📜', 'Configurable interface label: Administrator History'),
    'ui.backup_owner_494411': ('Users & Access', 'Backup Owner', '👑', 'Configurable interface label: Backup Owner'),
    'ui.change_permissions_23ac8f': ('Users & Access', 'Change Permissions ·', '🔐', 'Configurable interface label: Change Permissions ·'),
    'ui.confirm_e78630': ('Users & Access', 'Confirm', '✅', 'Configurable interface label: Confirm'),
    'ui.extend_suspension_6bf882': ('Users & Access', 'Extend Suspension', '📅', 'Configurable interface label: Extend Suspension'),
    'ui.glyph_ballot_box_with_check_b07bbb': ('Users & Access', '☑️', '☑️', 'Configurable interface label: '),
    'ui.glyph_closed_lock_with_key_0e524b': ('Users & Access', '🔐', '🔐', 'Configurable interface label: '),
    'ui.glyph_double_vertical_bar_a09806': ('Users & Access', '⏸️', '⏸️', 'Configurable interface label: '),
    'ui.message_user_60c00b': ('Users & Access', 'Message User', '✉️', 'Configurable interface label: Message User'),
    'ui.reject_reason_7da205': ('Users & Access', 'Reject with Reason', '❌', 'Configurable interface label: Reject with Reason'),
    'ui.reject_selected_8c41c8': ('Users & Access', 'Reject Selected', '❌', 'Configurable interface label: Reject Selected'),
    'ui.reject_selected_fd004f': ('Users & Access', 'Reject Selected ( )', '❌', 'Configurable interface label: Reject Selected ( )'),
    'ui.revoke_b9f854': ('Users & Access', 'Revoke', '🛑', 'Configurable interface label: Revoke'),
    'ui.role_must_delegated_backup_owner_603aa4': ('Users & Access', 'Role must be delegated or backup_owner.', '⚠️', 'Configurable interface label: Role must be delegated or backup_owner.'),
    'ui.select_3c535d': ('Users & Access', 'Select', '☑️', 'Configurable interface label: Select'),
    'ui.select_all_matching_752463': ('Users & Access', 'Select All Matching ( )', '☑️', 'Configurable interface label: Select All Matching ( )'),
    'ui.select_current_page_aa6732': ('Users & Access', 'Select Current Page', '☑️', 'Configurable interface label: Select Current Page'),
    'ui.send_all_comma_separated_list_35f45e': ('Users & Access', 'Send all or a comma-separated list of permissions.', '⚠️', 'Configurable interface label: Send all or a comma-separated list of permissions.'),
    'ui.send_number_days_example_7_f712e7': ('Users & Access', 'Send a number of days (for example 7) or a future date as YYYY-MM-DD.', '⚠️', 'Configurable interface label: Send a number of days (for example 7) or a future date as YYYY-MM-DD.'),
    'ui.send_telegram_id_permissions_role_22c13d': ('Users & Access', 'Send: telegram_id | permissions | role', '⚠️', 'Configurable interface label: Send: telegram_id | permissions | role'),
    'ui.unblock_26412d': ('Users & Access', 'Unblock', '🔓', 'Configurable interface label: Unblock'),
    'ui.unselect_68552a': ('Users & Access', 'Unselect', '⬜', 'Configurable interface label: Unselect'),
    'ui.user_activity_c28f0f': ('Users & Access', 'User Activity', '📜', 'Configurable interface label: User Activity'),
    'ui.view_records_f29d48': ('Users & Access', 'View Records', '👥', 'Configurable interface label: View Records'),
}

CATEGORIES = [
    "Branding",
    "Main Navigation",
    "User Panel",
    "Admin Panel",
    "System Overview",
    "Users & Access",
    "Source Registry",
    "Scan & Operations",
    "Reporting & Analytics",
    "System Administration",
    "Scanner Tools",
    "Scan Status",
    "Account Status",
    "Notifications",
    "Invoices and Payments",
    "Reports and Exports",
    "Security",
    "Database and Backups",
    "Providers",
    "Errors and Warnings",
    "Success and Confirmation",
    "Navigation and Back Buttons",
    "Image and Evidence Management",
]

# Legacy GLYPH keys map to registry keys where one exists; otherwise the static
# fallback in design.GLYPH stays authoritative.
GLYPH_TO_KEY = {
    "host": "scanner.host",
    "image": "scanner.image",
    "connection": "scanner.websocket",
    "user": "user.account",
    "history": "user.history",
    "report": "reports.pdf",
    "warning": "messages.warning",
    "denied": "security.denied",
}

_cache = {}
_loaded = False

_EMOJI_RE = re.compile(
    r"^(?:[\U0001F000-\U0001FAFF\u2600-\u27BF\u2300-\u23FF\u2B00-\u2BFF]"
    r"[\uFE0F\u200D\U0001F3FB-\U0001F3FF\u20E3\U000E0020-\U000E007F]*)+$"
)


def default_emoji(key, fallback=None):
    entry = DEFAULT_MAPPINGS.get(str(key))
    if entry:
        return entry[2]
    return fallback if fallback is not None else "📌"


def valid_emoji(value):
    text = str(value or "").strip()
    if not text or len(text) > 16:
        return False
    if any(c in text for c in ("\n", "\r", "\t")):
        return False
    return bool(_EMOJI_RE.match(text))


def _norm(row):
    return {
        "mapping_id": row.get("id"),
        "key": row.get("mapping_key"),
        "category": row.get("category"),
        "label": row.get("label"),
        "emoji": row.get("emoji"),
        "description": row.get("description"),
        "active": bool(row.get("active", 1)),
        "updated_by": row.get("updated_by"),
        "updated_at": row.get("updated_at"),
    }


def _seed_cache():
    if _cache:
        return
    for key, (category, label, mark, description) in DEFAULT_MAPPINGS.items():
        _cache[key] = {
            "mapping_id": None, "key": key, "category": category,
            "label": label, "emoji": mark, "description": description,
            "active": True, "updated_by": None, "updated_at": None,
        }


_seed_cache()


def get(key, fallback=None):
    """Resolve one mapping key with a safe fallback."""
    _seed_cache()
    item = _cache.get(str(key))
    if item and item.get("active") and valid_emoji(item.get("emoji")):
        return item["emoji"]
    return default_emoji(key, fallback)


def key_for_glyph(key):
    return GLYPH_TO_KEY.get(str(key))


def refresh_cache(mappings):
    """Replace the in-memory cache from a list of DB rows."""
    _seed_cache()
    for row in mappings or []:
        item = _norm(row)
        if item.get("key"):
            _cache[item["key"]] = item


async def ensure_defaults(db=None):
    """Seed all default mappings once.  Existing values are never overwritten."""
    db = db or await get_db()
    now = now_iso()
    for key, (category, label, mark, description) in DEFAULT_MAPPINGS.items():
        existing = await db.fetchone(
            "SELECT id FROM emoji_mappings WHERE mapping_key=?", (key,),
        )
        if not existing:
            try:
                await db.insert("emoji_mappings", {
                    "mapping_key": key, "category": category, "label": label,
                    "emoji": mark, "description": description, "active": 1,
                    "updated_by": None, "updated_at": now,
                })
            except Exception:
                pass
    await load_cache(db)


async def load_cache(db=None):
    db = db or await get_db()
    try:
        rows = await db.fetchall("SELECT * FROM emoji_mappings")
        refresh_cache(rows)
    except Exception:
        _seed_cache()
    return _cache


async def all_mappings(db=None):
    db = db or await get_db()
    await ensure_defaults(db)
    rows = await db.fetchall(
        "SELECT * FROM emoji_mappings ORDER BY category, label, mapping_key"
    )
    refresh_cache(rows)
    return [_norm(r) for r in rows]


async def search_mappings(query="", category=None, status=None, db=None):
    rows = await all_mappings(db)
    text = str(query or "").strip().lower()
    out = []
    for row in rows:
        if text and not any(
            text in str(row.get(field) or "").lower()
            for field in ("key", "label", "emoji", "description", "category")
        ):
            continue
        if category and row.get("category") != category:
            continue
        if status == "active" and not row.get("active"):
            continue
        if status == "disabled" and row.get("active"):
            continue
        out.append(row)
    return out


async def stats(db=None):
    rows = await all_mappings(db)
    keys = [r["key"] for r in rows]
    missing = [k for k in DEFAULT_MAPPINGS if k not in keys]
    active = sum(1 for r in rows if r.get("active"))
    disabled = sum(1 for r in rows if not r.get("active"))
    seen = set()
    duplicates = []
    for r in rows:
        val = (r.get("category"), r.get("emoji"))
        if val in seen and r.get("active"):
            duplicates.append(r["key"])
        seen.add(val)
    last = max((str(r.get("updated_at") or "") for r in rows), default="")
    return {
        "total": len(rows), "active": active, "disabled": disabled,
        "missing": len(missing), "missing_keys": missing,
        "conflicts": len(duplicates), "conflicting_keys": duplicates,
        "last_updated": last,
    }


async def _history(db, key, admin_id, previous, new, result="OK"):
    await db.insert("emoji_change_history", {
        "mapping_key": key, "admin_telegram_id": admin_id,
        "previous_value": previous, "new_value": new,
        "result": result, "changed_at": now_iso(),
    })


async def set_mapping(key, emoji_value=None, label=None, description=None,
                      category=None, active=None, admin_id=None):
    """Create or update one mapping.  Duplicate keys update the same record."""
    key = str(key or "").strip()
    if not key or not re.fullmatch(r"[a-z0-9_.-]{2,80}", key):
        raise ValueError("Mapping key must use lowercase letters, numbers, dot, dash or underscore.")
    if emoji_value is not None and not valid_emoji(emoji_value):
        raise ValueError("Enter one valid Telegram-compatible emoji value.")
    db = await get_db()
    await ensure_defaults(db)
    existing = await db.fetchone(
        "SELECT * FROM emoji_mappings WHERE mapping_key=?", (key,),
    )
    now = now_iso()
    if existing:
        previous = existing.get("emoji")
        data = {"updated_at": now, "updated_by": admin_id}
        if emoji_value is not None:
            data["emoji"] = str(emoji_value).strip()
        if label is not None:
            if not str(label).strip():
                raise ValueError("Label cannot be blank.")
            data["label"] = str(label).strip()[:80]
        if description is not None:
            data["description"] = str(description).strip()[:240]
        if category is not None:
            if category not in CATEGORIES:
                raise ValueError("Unknown emoji category.")
            data["category"] = category
        if active is not None:
            data["active"] = 1 if active else 0
        await db.update("emoji_mappings", data, "mapping_key=?", (key,))
        new_value = data.get("emoji", previous)
        await _history(db, key, admin_id, previous, new_value)
    else:
        default = DEFAULT_MAPPINGS.get(key)
        mark = str(emoji_value).strip() if emoji_value is not None else (
            default[2] if default else None
        )
        if not mark or not valid_emoji(mark):
            raise ValueError("Enter one valid Telegram-compatible emoji value.")
        cat = category or (default[0] if default else "System Administration")
        if cat not in CATEGORIES:
            raise ValueError("Unknown emoji category.")
        await db.insert("emoji_mappings", {
            "mapping_key": key, "category": cat,
            "label": str(label or (default[1] if default else key))[:80],
            "emoji": mark,
            "description": str(description or (default[3] if default else ""))[:240],
            "active": 1 if active is None else (1 if active else 0),
            "updated_by": admin_id, "updated_at": now,
        })
        await _history(db, key, admin_id, None, mark)
    await load_cache(db)
    from security.audit import log_audit
    await log_audit(admin_id, "emoji_mapping_changed", "emoji", key,
                    "%s -> %s" % (existing.get("emoji") if existing else None,
                                  emoji_value if emoji_value is not None else "updated"))
    return await db.fetchone(
        "SELECT * FROM emoji_mappings WHERE mapping_key=?", (key,),
    )


async def toggle_mapping(key, active, admin_id=None):
    return await set_mapping(key, active=active, admin_id=admin_id)


async def restore_defaults(admin_id=None):
    db = await get_db()
    now = now_iso()
    restored = 0
    for key, (category, label, mark, description) in DEFAULT_MAPPINGS.items():
        existing = await db.fetchone(
            "SELECT * FROM emoji_mappings WHERE mapping_key=?", (key,),
        )
        if existing:
            await db.update("emoji_mappings", {
                "emoji": mark, "label": label, "description": description,
                "category": category, "active": 1, "updated_by": admin_id,
                "updated_at": now,
            }, "mapping_key=?", (key,))
            if existing.get("emoji") != mark:
                await _history(db, key, admin_id, existing.get("emoji"), mark)
            restored += 1
        else:
            await db.insert("emoji_mappings", {
                "mapping_key": key, "category": category, "label": label,
                "emoji": mark, "description": description, "active": 1,
                "updated_by": admin_id, "updated_at": now,
            })
            await _history(db, key, admin_id, None, mark)
            restored += 1
    await load_cache(db)
    from security.audit import log_audit
    await log_audit(admin_id, "emoji_defaults_restored", "emoji", "all",
                    "Restored %d mappings" % restored)
    return restored


async def change_history(key=None, limit=50, db=None):
    db = db or await get_db()
    if key:
        return await db.fetchall(
            "SELECT * FROM emoji_change_history WHERE mapping_key=? "
            "ORDER BY id DESC LIMIT ?", (key, limit),
        )
    return await db.fetchall(
        "SELECT * FROM emoji_change_history ORDER BY id DESC LIMIT ?", (limit,),
    )


def preview_lines():
    """Preview using the actual in-memory registry."""
    return {
        "main_dashboard": [
            "%s User Panel" % get("navigation.user_panel"),
            "%s Admin Panel" % get("navigation.admin_panel"),
            "%s Help & Contact" % get("user.help"),
        ],
        "user_panel": [
            "%s Image Scanner" % get("scanner.image"),
            "%s Host Scanner" % get("scanner.host"),
            "%s Subdomain Discovery" % get("scanner.subdomain"),
            "%s WebSocket Tester" % get("scanner.websocket"),
            "%s Menu" % get("navigation.secondary_menu"),
        ],
        "admin_panel": [
            "%s Message Users" % get("admin.messages"),
            "%s Invoice Management" % get("admin.invoices"),
            "%s Features" % get("navigation.features"),
        ],
        "features_menu": [
            "%s System Overview" % get("admin.overview"),
            "%s Users & Access" % get("admin.users_access"),
            "%s Source Registry" % get("admin.source_registry"),
            "%s Scan & Operations" % get("admin.scan_operations"),
            "%s Reporting & Analytics" % get("admin.reporting"),
            "%s System Administration" % get("admin.system"),
        ],
        "scanner_results": [
            "%s Completed" % get("status.completed"),
            "%s Failed" % get("status.failed"),
            "%s Running" % get("status.running"),
        ],
        "notifications": [
            "%s Notifications" % get("notifications.center"),
            "%s Unread" % get("notifications.unread"),
        ],
        "reports": [
            "%s PDF" % get("reports.pdf"),
            "%s Excel" % get("reports.excel"),
        ],
        "invoices": [
            "%s My Invoices" % get("user.invoices"),
            "%s Paid" % get("invoices.paid"),
            "%s Overdue" % get("invoices.overdue"),
        ],
    }
