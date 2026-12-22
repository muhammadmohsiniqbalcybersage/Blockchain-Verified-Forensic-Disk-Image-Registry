# Single Sidebar Navigation Architecture

## Layout Structure
Every authenticated page extends `frontend/templates/layouts/workspace.html`, which renders:
1. **Exactly One Sidebar** (`components/sidebar.html`): 260px expanded, 76px collapsed, dynamically filtered by `navigation_service.build_sidebar_navigation()` from the user's server-side permissions.
2. **Exactly One Topbar** (`components/topbar.html`): Sidebar toggle, dynamic `breadcrumbs.html`, `Ctrl+K` permission-scoped global search, blockchain status (`Not configured` until contract phase), `notification_panel.html`, and `profile_menu.html`.
3. **One Main Content Container** (`{% block workspace_content %}`): Child templates contain only page-specific content and never include another sidebar or topbar.
4. **Responsive Drawer:** Below `960px`, the same sidebar adapts into a slide-in drawer with backdrop overlay and Escape key support.
