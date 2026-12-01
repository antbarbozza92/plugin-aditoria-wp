<?php
/**
 * Painel Administrativo, Endpoints AJAX, Exportação CSV e Widget de Dashboard
 * do Plugin WP Auditoria & Gerenciador de Permissões.
 *
 * @package WPAuditoriaPermissoes
 */

if (!defined('ABSPATH')) {
    exit;
}

class WPAP_Admin
{
    private static $initialized = false;

    public static function init()
    {
        if (self::$initialized) {
            return;
        }
        self::$initialized = true;

        add_action('admin_menu', array(__CLASS__, 'register_admin_menu'));
        add_action('admin_enqueue_scripts', array(__CLASS__, 'enqueue_assets'));
        add_action('wp_dashboard_setup', array(__CLASS__, 'register_dashboard_widget'));

        // Endpoints AJAX Seguros
        add_action('wp_ajax_wpap_save_role_caps', array(__CLASS__, 'ajax_save_role_caps'));
        add_action('wp_ajax_wpap_create_role', array(__CLASS__, 'ajax_create_role'));
        add_action('wp_ajax_wpap_delete_role', array(__CLASS__, 'ajax_delete_role'));
        add_action('wp_ajax_wpap_create_capability', array(__CLASS__, 'ajax_create_capability'));
        add_action('wp_ajax_wpap_get_user_permissions', array(__CLASS__, 'ajax_get_user_permissions'));
        add_action('wp_ajax_wpap_save_user_permissions', array(__CLASS__, 'ajax_save_user_permissions'));
        add_action('wp_ajax_wpap_save_menu_restrictions', array(__CLASS__, 'ajax_save_menu_restrictions'));
        add_action('wp_ajax_wpap_save_settings', array(__CLASS__, 'ajax_save_settings'));
        add_action('wp_ajax_wpap_purge_logs', array(__CLASS__, 'ajax_purge_logs'));
        add_action('admin_post_wpap_export_csv', array(__CLASS__, 'handle_export_csv'));
    }

    public static function can_view_audit()
    {
        return current_user_can('manage_options') || current_user_can('manage_wpap_audit');
    }

    public static function can_manage_permissions()
    {
        return current_user_can('manage_options') || current_user_can('manage_wpap_permissions');
    }

    /**
     * Registra o menu e submenus no painel do WordPress
     */
    public static function register_admin_menu()
    {
        $can_audit = self::can_view_audit();
        $can_perms = self::can_manage_permissions();

        if (!$can_audit && !$can_perms) {
            return;
        }

        $audit_cap = current_user_can('manage_wpap_audit') ? 'manage_wpap_audit' : 'manage_options';
        $perms_cap = current_user_can('manage_wpap_permissions') ? 'manage_wpap_permissions' : 'manage_options';
        $main_cap  = $can_audit ? $audit_cap : $perms_cap;

        add_menu_page(
            'Auditoria & Permissões',
            'Auditoria & Permissões',
            $main_cap,
            'wp-auditoria-permissoes',
            array(__CLASS__, 'render_admin_page'),
            'dashicons-shield-alt',
            59
        );

        if ($can_audit) {
            add_submenu_page(
                'wp-auditoria-permissoes',
                'Logs de Auditoria',
                '📊 Logs de Auditoria',
                $audit_cap,
                'wp-auditoria-permissoes',
                array(__CLASS__, 'render_admin_page')
            );
        }

        if ($can_perms) {
            add_submenu_page(
                'wp-auditoria-permissoes',
                'Perfis & Capacidades',
                '🛡️ Perfis & Capacidades',
                $perms_cap,
                $can_audit ? 'wp-auditoria-permissoes-roles' : 'wp-auditoria-permissoes',
                array(__CLASS__, 'render_roles_shortcut')
            );

            add_submenu_page(
                'wp-auditoria-permissoes',
                'Permissões por Usuário',
                '👤 Permissões por Usuário',
                $perms_cap,
                'wp-auditoria-permissoes-users',
                array(__CLASS__, 'render_users_shortcut')
            );
        }
    }

    public static function render_roles_shortcut()
    {
        $_GET['tab'] = 'roles';
        self::render_admin_page();
    }

    public static function render_users_shortcut()
    {
        $_GET['tab'] = 'users';
        self::render_admin_page();
    }

    /**
     * Carrega CSS e JS apenas nas páginas do plugin
     */
    public static function enqueue_assets($hook)
    {
        if (strpos($hook, 'wp-auditoria-permissoes') === false) {
            return;
        }

        wp_enqueue_style(
            'wpap-admin-css',
            WPAP_PLUGIN_URL . 'assets/css/wpap-admin.css',
            array(),
            WPAP_VERSION . '.' . @filemtime(WPAP_PLUGIN_DIR . 'assets/css/wpap-admin.css')
        );

        wp_enqueue_script(
            'wpap-admin-js',
            WPAP_PLUGIN_URL . 'assets/js/wpap-admin.js',
            array('jquery'),
            WPAP_VERSION . '.' . @filemtime(WPAP_PLUGIN_DIR . 'assets/js/wpap-admin.js'),
            true
        );

        wp_localize_script('wpap-admin-js', 'WPAPAdmin', array(
            'ajaxUrl'      => admin_url('admin-ajax.php', 'relative'),
            'nonce'        => wp_create_nonce('wpap_admin_nonce'),
            'rolesData'    => WPAP_Permissions::get_all_roles_data(),
            'capGroups'    => WPAP_Permissions::get_all_capabilities_grouped(),
            'capLabels'    => WPAP_Permissions::get_capability_labels(),
            'menuRestrictions' => get_option('wpap_role_menu_restrictions', array()),
        ));
    }

    /**
     * Widget resumo no Painel Inicial do WordPress
     */
    public static function register_dashboard_widget()
    {
        if (!self::can_view_audit()) {
            return;
        }
        wp_add_dashboard_widget(
            'wpap_audit_dashboard_widget',
            '🛡️ Auditoria & Segurança do Site',
            array(__CLASS__, 'render_dashboard_widget')
        );
    }

    public static function render_dashboard_widget()
    {
        $stats = WPAP_Logger::get_stats();
        $recent = WPAP_Logger::query_logs(array('per_page' => 5));
        ?>
        <div style="display:flex;gap:10px;margin-bottom:12px;text-align:center;">
            <div style="flex:1;background:#f0f6fc;padding:8px;border-radius:6px;">
                <strong style="font-size:18px;color:#1d2327;display:block;"><?php echo esc_html($stats['today']); ?></strong>
                <span style="font-size:11px;color:#50575e;">Eventos Hoje</span>
            </div>
            <div style="flex:1;background:#fcf0f1;padding:8px;border-radius:6px;">
                <strong style="font-size:18px;color:#d63638;display:block;"><?php echo esc_html($stats['failed_logins']); ?></strong>
                <span style="font-size:11px;color:#50575e;">Logins Falhos</span>
            </div>
            <div style="flex:1;background:#fcf9e8;padding:8px;border-radius:6px;">
                <strong style="font-size:18px;color:#996800;display:block;"><?php echo esc_html($stats['perm_changes']); ?></strong>
                <span style="font-size:11px;color:#50575e;">Alt. Permissões</span>
            </div>
        </div>
        <?php if (!empty($recent['items'])) : ?>
            <ul style="margin:0 0 10px 0;">
                <?php foreach ($recent['items'] as $item) : ?>
                    <li style="border-bottom:1px solid #f0f0f1;padding:6px 0;font-size:12px;">
                        <strong><?php echo esc_html($item->user_login); ?>:</strong>
                        <?php echo esc_html($item->description); ?>
                        <span style="color:#8c8f94;display:block;font-size:11px;">
                            <?php echo esc_html(mysql2date('d/m/Y H:i', $item->created_at)); ?> • IP: <?php echo esc_html($item->ip_address); ?>
                        </span>
                    </li>
                <?php endforeach; ?>
            </ul>
        <?php endif; ?>
        <p style="margin:0;text-align:right;">
            <a href="<?php echo esc_url(admin_url('admin.php?page=wp-auditoria-permissoes')); ?>" class="button button-primary button-small">Abrir Central de Auditoria & Permissões</a>
        </p>
        <?php
    }

    // =========================================================================
    // RENDERIZAÇÃO DA PÁGINA PRINCIPAL DO PLUGIN
    // =========================================================================

    public static function render_admin_page()
    {
        $can_audit = self::can_view_audit();
        $can_perms = self::can_manage_permissions();

        if (!$can_audit && !$can_perms) {
            wp_die('Você não tem permissão para acessar esta página.');
        }

        $default_tab = $can_audit ? 'logs' : 'roles';
        $active_tab  = isset($_GET['tab']) ? sanitize_key($_GET['tab']) : $default_tab;
        $stats       = WPAP_Logger::get_stats();
        $roles_data  = WPAP_Permissions::get_all_roles_data();
        $cap_groups  = WPAP_Permissions::get_all_capabilities_grouped();
        $cap_labels  = WPAP_Permissions::get_capability_labels();
        $settings    = WPAP_Logger::get_settings();
        ?>
        <div class="wrap wpap-wrap">
            <!-- Cabeçalho -->
            <div class="wpap-header">
                <div class="wpap-header-title">
                    <span class="dashicons dashicons-shield-alt wpap-logo-icon"></span>
                    <div>
                        <h1>WP Auditoria & Gerenciador Universal de Permissões</h1>
                        <p>Monitoramento completo de atividades, segurança e controle granular de perfis, capacidades e acessos de usuários</p>
                    </div>
                </div>
                <div class="wpap-header-badges">
                    <span class="wpap-status-pill <?php echo !empty($settings['enabled']) ? 'is-active' : 'is-paused'; ?>">
                        <span class="wpap-dot"></span>
                        <?php echo !empty($settings['enabled']) ? 'Auditoria Ativa em Tempo Real' : 'Auditoria Pausada'; ?>
                    </span>
                </div>
            </div>

            <!-- Cards de Estatísticas -->
            <div class="wpap-kpi-grid">
                <div class="wpap-kpi-card">
                    <div class="wpap-kpi-icon is-blue"><span class="dashicons dashicons-list-view"></span></div>
                    <div>
                        <span class="wpap-kpi-value"><?php echo number_format_i18n($stats['total']); ?></span>
                        <span class="wpap-kpi-label">Total de Eventos Auditados</span>
                    </div>
                </div>
                <div class="wpap-kpi-card">
                    <div class="wpap-kpi-icon is-green"><span class="dashicons dashicons-calendar-alt"></span></div>
                    <div>
                        <span class="wpap-kpi-value"><?php echo number_format_i18n($stats['today']); ?></span>
                        <span class="wpap-kpi-label">Atividades Hoje</span>
                    </div>
                </div>
                <div class="wpap-kpi-card">
                    <div class="wpap-kpi-icon is-purple"><span class="dashicons dashicons-admin-users"></span></div>
                    <div>
                        <span class="wpap-kpi-value"><?php echo count($roles_data); ?> Perfis</span>
                        <span class="wpap-kpi-label"><?php echo number_format_i18n($stats['perm_changes']); ?> Alterações de Permissão</span>
                    </div>
                </div>
                <div class="wpap-kpi-card">
                    <div class="wpap-kpi-icon is-red"><span class="dashicons dashicons-warning"></span></div>
                    <div>
                        <span class="wpap-kpi-value"><?php echo number_format_i18n($stats['failed_logins']); ?></span>
                        <span class="wpap-kpi-label">Tentativas de Login Falhas</span>
                    </div>
                </div>
            </div>

            <!-- Navegação por Abas -->
            <nav class="wpap-tabs-nav">
                <?php if ($can_audit) : ?>
                    <a href="<?php echo esc_url(admin_url('admin.php?page=wp-auditoria-permissoes&tab=logs')); ?>" class="wpap-tab-link <?php echo $active_tab === 'logs' ? 'is-active' : ''; ?>" data-tab="logs">
                        <span class="dashicons dashicons-visibility"></span> Logs de Auditoria
                    </a>
                <?php endif; ?>
                <?php if ($can_perms) : ?>
                    <a href="<?php echo esc_url(admin_url('admin.php?page=wp-auditoria-permissoes&tab=roles')); ?>" class="wpap-tab-link <?php echo $active_tab === 'roles' ? 'is-active' : ''; ?>" data-tab="roles">
                        <span class="dashicons dashicons-shield"></span> Perfis & Capacidades (Roles)
                    </a>
                    <a href="<?php echo esc_url(admin_url('admin.php?page=wp-auditoria-permissoes&tab=users')); ?>" class="wpap-tab-link <?php echo $active_tab === 'users' ? 'is-active' : ''; ?>" data-tab="users">
                        <span class="dashicons dashicons-admin-users"></span> Permissões por Usuário
                    </a>
                    <a href="<?php echo esc_url(admin_url('admin.php?page=wp-auditoria-permissoes&tab=menus')); ?>" class="wpap-tab-link <?php echo $active_tab === 'menus' ? 'is-active' : ''; ?>" data-tab="menus">
                        <span class="dashicons dashicons-menu-alt3"></span> Acesso a Menus do Painel
                    </a>
                    <a href="<?php echo esc_url(admin_url('admin.php?page=wp-auditoria-permissoes&tab=settings')); ?>" class="wpap-tab-link <?php echo $active_tab === 'settings' ? 'is-active' : ''; ?>" data-tab="settings">
                        <span class="dashicons dashicons-admin-generic"></span> Configurações
                    </a>
                <?php endif; ?>
            </nav>

            <!-- Conteúdo das Abas -->
            <div class="wpap-tab-container">
                <?php
                switch ($active_tab) {
                    case 'roles':
                        self::render_tab_roles($roles_data, $cap_groups, $cap_labels);
                        break;
                    case 'users':
                        self::render_tab_users($roles_data, $cap_groups, $cap_labels);
                        break;
                    case 'menus':
                        self::render_tab_menus($roles_data);
                        break;
                    case 'settings':
                        self::render_tab_settings($settings);
                        break;
                    case 'logs':
                    default:
                        self::render_tab_logs();
                        break;
                }
                ?>
            </div>
        </div>

        <!-- Modal de Detalhes do Evento de Auditoria -->
        <div id="wpap-log-modal" class="wpap-modal" style="display:none;">
            <div class="wpap-modal-backdrop"></div>
            <div class="wpap-modal-dialog">
                <div class="wpap-modal-header">
                    <h3><span class="dashicons dashicons-analytics"></span> Detalhes Técnicos do Evento Auditado</h3>
                    <button type="button" class="wpap-modal-close">&times;</button>
                </div>
                <div class="wpap-modal-body" id="wpap-log-modal-content"></div>
                <div class="wpap-modal-footer">
                    <button type="button" class="button wpap-modal-close">Fechar</button>
                </div>
            </div>
        </div>
        <?php
    }

    // =========================================================================
    // ABA 1: LOGS DE AUDITORIA
    // =========================================================================

    private static function render_tab_logs()
    {
        if (!self::can_view_audit()) {
            echo '<div class="notice notice-error"><p>Você não possui permissão para visualizar logs de auditoria.</p></div>';
            return;
        }

        $search    = isset($_GET['s_log']) ? sanitize_text_field(wp_unslash($_GET['s_log'])) : '';
        $category  = isset($_GET['cat']) ? sanitize_key($_GET['cat']) : '';
        $severity  = isset($_GET['sev']) ? sanitize_key($_GET['sev']) : '';
        $user_id   = isset($_GET['uid']) ? intval($_GET['uid']) : 0;
        $date_from = isset($_GET['d_from']) ? sanitize_text_field(wp_unslash($_GET['d_from'])) : '';
        $date_to   = isset($_GET['d_to']) ? sanitize_text_field(wp_unslash($_GET['d_to'])) : '';
        $paged     = isset($_GET['paged']) ? max(1, intval($_GET['paged'])) : 1;

        $logs_data = WPAP_Logger::query_logs(array(
            'search'    => $search,
            'category'  => $category,
            'severity'  => $severity,
            'user_id'   => $user_id,
            'date_from' => $date_from,
            'date_to'   => $date_to,
            'page'      => $paged,
            'per_page'  => 25,
        ));

        $categories_labels = array(
            'auth'        => '🔑 Autenticação & Login',
            'permissions' => '🛡️ Permissões & Perfis',
            'users'       => '👥 Contas de Usuários',
            'content'     => '📝 Conteúdo (Posts/Páginas/CPTs)',
            'media'       => '🖼️ Mídia & Arquivos',
            'taxonomy'    => '🏷️ Categorias & Taxonomias',
            'system'      => '⚙️ Sistema, Plugins & Temas',
            'custom'      => '🧩 Módulos Customizados',
        );

        $severity_labels = array(
            'info'     => array('label' => 'Info', 'class' => 'is-info'),
            'warning'  => array('label' => 'Atenção', 'class' => 'is-warning'),
            'critical' => array('label' => 'Crítico', 'class' => 'is-critical'),
        );

        $export_url = wp_nonce_url(
            add_query_arg(
                array(
                    'action' => 'wpap_export_csv',
                    's_log'  => $search,
                    'cat'    => $category,
                    'sev'    => $severity,
                    'uid'    => $user_id,
                    'd_from' => $date_from,
                    'd_to'   => $date_to,
                ),
                admin_url('admin-post.php')
            ),
            'wpap_export_csv_nonce'
        );
        ?>
        <div class="wpap-card">
            <form method="get" action="<?php echo esc_url(admin_url('admin.php')); ?>" class="wpap-filter-bar">
                <input type="hidden" name="page" value="wp-auditoria-permissoes" />
                <input type="hidden" name="tab" value="logs" />

                <div class="wpap-filter-group">
                    <label>Busca Livre</label>
                    <input type="text" name="s_log" value="<?php echo esc_attr($search); ?>" placeholder="Usuário, IP, descrição, post..." />
                </div>

                <div class="wpap-filter-group">
                    <label>Categoria</label>
                    <select name="cat">
                        <option value="">Todas as Categorias</option>
                        <?php foreach ($categories_labels as $c_key => $c_label) : ?>
                            <option value="<?php echo esc_attr($c_key); ?>" <?php selected($category, $c_key); ?>><?php echo esc_html($c_label); ?></option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="wpap-filter-group">
                    <label>Severidade</label>
                    <select name="sev">
                        <option value="">Todas</option>
                        <option value="info" <?php selected($severity, 'info'); ?>>Info</option>
                        <option value="warning" <?php selected($severity, 'warning'); ?>>Atenção</option>
                        <option value="critical" <?php selected($severity, 'critical'); ?>>Crítico</option>
                    </select>
                </div>

                <div class="wpap-filter-group">
                    <label>De</label>
                    <input type="date" name="d_from" value="<?php echo esc_attr($date_from); ?>" />
                </div>

                <div class="wpap-filter-group">
                    <label>Até</label>
                    <input type="date" name="d_to" value="<?php echo esc_attr($date_to); ?>" />
                </div>

                <div class="wpap-filter-actions">
                    <button type="submit" class="button button-primary"><span class="dashicons dashicons-search"></span> Filtrar</button>
                    <a href="<?php echo esc_url(admin_url('admin.php?page=wp-auditoria-permissoes&tab=logs')); ?>" class="button">Limpar</a>
                    <a href="<?php echo esc_url($export_url); ?>" class="button wpap-btn-outline"><span class="dashicons dashicons-download"></span> Exportar CSV</a>
                </div>
            </form>

            <div class="wpap-table-responsive">
                <table class="wpap-table">
                    <thead>
                        <tr>
                            <th width="145">Data / Hora</th>
                            <th width="180">Usuário / Perfil</th>
                            <th width="125">Endereço IP</th>
                            <th width="165">Categoria / Ação</th>
                            <th width="95">Nível</th>
                            <th>Descrição do Evento & Objeto</th>
                            <th width="95" style="text-align:center;">Detalhes</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php if (empty($logs_data['items'])) : ?>
                            <tr>
                                <td colspan="7" class="wpap-empty-state">
                                    <span class="dashicons dashicons-info-outline"></span>
                                    Nenhum evento encontrado para os filtros selecionados.
                                </td>
                            </tr>
                        <?php else : ?>
                            <?php foreach ($logs_data['items'] as $log) :
                                $sev_info  = $severity_labels[$log->severity] ?? $severity_labels['info'];
                                $cat_label = $categories_labels[$log->event_category] ?? $log->event_category;
                                $detail_payload = array(
                                    'id'          => $log->id,
                                    'created_at'  => mysql2date('d/m/Y H:i:s', $log->created_at),
                                    'user_id'     => $log->user_id,
                                    'user_login'  => $log->user_login,
                                    'user_email'  => $log->user_email,
                                    'user_roles'  => $log->user_roles,
                                    'ip_address'  => $log->ip_address,
                                    'user_agent'  => $log->user_agent,
                                    'category'    => $cat_label,
                                    'action'      => $log->event_action,
                                    'severity'    => $sev_info['label'],
                                    'object_type' => $log->object_type,
                                    'object_id'   => $log->object_id,
                                    'object_name' => $log->object_name,
                                    'description' => $log->description,
                                    'request_uri' => $log->request_uri,
                                    'metadata'    => !empty($log->metadata) ? json_decode($log->metadata, true) : array(),
                                );
                                ?>
                                <tr>
                                    <td>
                                        <strong><?php echo esc_html(mysql2date('d/m/Y', $log->created_at)); ?></strong>
                                        <span class="wpap-subtext"><?php echo esc_html(mysql2date('H:i:s', $log->created_at)); ?></span>
                                    </td>
                                    <td>
                                        <strong><?php echo esc_html($log->user_login ?: 'visitante'); ?></strong>
                                        <?php if (!empty($log->user_roles)) : ?>
                                            <span class="wpap-role-tag"><?php echo esc_html($log->user_roles); ?></span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <code class="wpap-ip-code"><?php echo esc_html($log->ip_address); ?></code>
                                    </td>
                                    <td>
                                        <span class="wpap-cat-label"><?php echo esc_html($cat_label); ?></span>
                                        <code class="wpap-action-code"><?php echo esc_html($log->event_action); ?></code>
                                    </td>
                                    <td>
                                        <span class="wpap-badge <?php echo esc_attr($sev_info['class']); ?>">
                                            <?php echo esc_html($sev_info['label']); ?>
                                        </span>
                                    </td>
                                    <td>
                                        <div class="wpap-desc-text"><?php echo esc_html($log->description); ?></div>
                                        <?php if (!empty($log->object_name) || !empty($log->object_type)) : ?>
                                            <span class="wpap-subtext">
                                                Alvo: <strong><?php echo esc_html($log->object_type); ?></strong>
                                                <?php if (!empty($log->object_id) && $log->object_id !== '0') : ?>
                                                    (#<?php echo esc_html($log->object_id); ?>)
                                                <?php endif; ?>
                                                <?php if (!empty($log->object_name)) : ?>
                                                    — <?php echo esc_html($log->object_name); ?>
                                                <?php endif; ?>
                                            </span>
                                        <?php endif; ?>
                                    </td>
                                    <td style="text-align:center;">
                                        <button type="button" class="button button-small wpap-btn-view-log" data-log="<?php echo esc_attr(wp_json_encode($detail_payload)); ?>">
                                            <span class="dashicons dashicons-search"></span> Ver
                                        </button>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        <?php endif; ?>
                    </tbody>
                </table>
            </div>

            <!-- Paginação -->
            <?php if ($logs_data['total_pages'] > 1) : ?>
                <div class="wpap-pagination">
                    <span class="wpap-pagination-info">
                        Exibindo página <strong><?php echo intval($logs_data['page']); ?></strong> de <strong><?php echo intval($logs_data['total_pages']); ?></strong>
                        (<?php echo number_format_i18n($logs_data['total']); ?> registros)
                    </span>
                    <div class="wpap-pagination-links">
                        <?php
                        echo paginate_links(array(
                            'base'      => add_query_arg('paged', '%#%'),
                            'format'    => '',
                            'prev_text' => '&laquo; Anterior',
                            'next_text' => 'Próxima &raquo;',
                            'total'     => $logs_data['total_pages'],
                            'current'   => $logs_data['page'],
                        ));
                        ?>
                    </div>
                </div>
            <?php endif; ?>
        </div>
        <?php
    }

    // =========================================================================
    // ABA 2: GERENCIADOR DE PERFIS E CAPACIDADES (ROLES & CAPABILITIES)
    // =========================================================================

    private static function render_tab_roles($roles_data, $cap_groups, $cap_labels)
    {
        if (!self::can_manage_permissions()) {
            echo '<div class="notice notice-error"><p>Você não possui permissão para alterar perfis e capacidades.</p></div>';
            return;
        }
        $first_role = array_key_first($roles_data);
        ?>
        <div class="wpap-roles-layout">
            <!-- Coluna Lateral: Lista de Perfis + Criação de Perfil/Capacidade -->
            <div class="wpap-roles-sidebar">
                <div class="wpap-card">
                    <div class="wpap-card-header">
                        <h3>🛡️ Perfis do Site (Roles)</h3>
                    </div>
                    <ul class="wpap-role-list" id="wpap-role-selector">
                        <?php foreach ($roles_data as $r_slug => $r_info) : ?>
                            <li class="wpap-role-item <?php echo $r_slug === $first_role ? 'is-active' : ''; ?>" data-role="<?php echo esc_attr($r_slug); ?>">
                                <div class="wpap-role-item-main">
                                    <strong><?php echo esc_html($r_info['name']); ?></strong>
                                    <code><?php echo esc_html($r_slug); ?></code>
                                </div>
                                <div class="wpap-role-item-meta">
                                    <span title="Usuários neste perfil"><span class="dashicons dashicons-admin-users"></span> <?php echo intval($r_info['user_count']); ?></span>
                                    <span class="wpap-role-cap-badge" id="wpap-role-count-<?php echo esc_attr($r_slug); ?>"><?php echo intval($r_info['caps_count']); ?> perm.</span>
                                </div>
                            </li>
                        <?php endforeach; ?>
                    </ul>
                </div>

                <!-- Card: Criar Novo Perfil -->
                <div class="wpap-card" style="margin-top:16px;">
                    <div class="wpap-card-header">
                        <h3>➕ Criar Novo Perfil</h3>
                    </div>
                    <div class="wpap-card-body">
                        <div class="wpap-form-field">
                            <label>Identificador (Slug)</label>
                            <input type="text" id="wpap-new-role-slug" placeholder="ex: coordenador_curso" />
                        </div>
                        <div class="wpap-form-field">
                            <label>Nome de Exibição</label>
                            <input type="text" id="wpap-new-role-name" placeholder="ex: Coordenador de Curso" />
                        </div>
                        <div class="wpap-form-field">
                            <label>Copiar Permissões de (Opcional)</label>
                            <select id="wpap-new-role-clone">
                                <option value="">-- Começar apenas com leitura (read) --</option>
                                <?php foreach ($roles_data as $r_slug => $r_info) : ?>
                                    <option value="<?php echo esc_attr($r_slug); ?>"><?php echo esc_html($r_info['name']); ?> (<?php echo esc_html($r_slug); ?>)</option>
                                <?php endforeach; ?>
                            </select>
                        </div>
                        <button type="button" class="button button-primary" id="wpap-btn-create-role" style="width:100%;">
                            Criar Perfil de Usuário
                        </button>
                    </div>
                </div>

                <!-- Card: Criar Nova Capacidade Customizada -->
                <div class="wpap-card" style="margin-top:16px;">
                    <div class="wpap-card-header">
                        <h3>🔑 Registrar Nova Capacidade</h3>
                    </div>
                    <div class="wpap-card-body">
                        <div class="wpap-form-field">
                            <label>Identificador da Capacidade</label>
                            <input type="text" id="wpap-new-cap-slug" placeholder="ex: gerenciar_relatorios" />
                        </div>
                        <button type="button" class="button" id="wpap-btn-create-cap" style="width:100%;">
                            Adicionar Capacidade ao Site
                        </button>
                    </div>
                </div>
            </div>

            <!-- Coluna Principal: Matriz de Capacidades do Perfil Selecionado -->
            <div class="wpap-roles-main">
                <div class="wpap-card">
                    <div class="wpap-role-toolbar">
                        <div class="wpap-role-toolbar-left">
                            <label for="wpap-edit-role-name" class="wpap-toolbar-label">Nome do Perfil:</label>
                            <input type="text" id="wpap-edit-role-name" class="wpap-role-name-input" value="" />
                            <code id="wpap-current-role-slug" class="wpap-slug-badge"></code>
                        </div>
                        <div class="wpap-role-toolbar-right">
                            <input type="text" id="wpap-filter-caps" placeholder="🔍 Filtrar permissões..." class="wpap-cap-search" />
                            <button type="button" class="button" id="wpap-btn-check-all-caps">Marcar Visíveis</button>
                            <button type="button" class="button" id="wpap-btn-uncheck-all-caps">Desmarcar Visíveis</button>
                            <button type="button" class="button wpap-btn-danger" id="wpap-btn-delete-role" style="display:none;">Excluir Perfil</button>
                            <button type="button" class="button button-primary button-large" id="wpap-btn-save-role">
                                <span class="dashicons dashicons-saved"></span> Salvar Permissões do Perfil
                            </button>
                        </div>
                    </div>

                    <div class="wpap-caps-groups-container" id="wpap-role-caps-matrix">
                        <?php foreach ($cap_groups as $group_key => $group) :
                            if (empty($group['caps'])) {
                                continue;
                            }
                            ?>
                            <div class="wpap-cap-group-box" data-group="<?php echo esc_attr($group_key); ?>">
                                <div class="wpap-cap-group-header">
                                    <h4><?php echo esc_html($group['label']); ?></h4>
                                    <span class="wpap-cap-group-count"><?php echo count($group['caps']); ?> capacidades</span>
                                </div>
                                <div class="wpap-cap-grid">
                                    <?php foreach ($group['caps'] as $cap_slug) :
                                        $friendly = $cap_labels[$cap_slug] ?? '';
                                        ?>
                                        <label class="wpap-cap-checkbox-card" data-cap-search="<?php echo esc_attr(strtolower($cap_slug . ' ' . $friendly)); ?>">
                                            <input type="checkbox" class="wpap-role-cap-cb" value="<?php echo esc_attr($cap_slug); ?>" />
                                            <div class="wpap-cap-card-info">
                                                <code class="wpap-cap-slug"><?php echo esc_html($cap_slug); ?></code>
                                                <?php if ($friendly) : ?>
                                                    <span class="wpap-cap-desc"><?php echo esc_html($friendly); ?></span>
                                                <?php endif; ?>
                                            </div>
                                        </label>
                                    <?php endforeach; ?>
                                </div>
                            </div>
                        <?php endforeach; ?>
                    </div>
                </div>
            </div>
        </div>
        <?php
    }

    // =========================================================================
    // ABA 3: PERMISSÕES INDIVIDUAIS POR USUÁRIO E BLOQUEIO DE CONTA
    // =========================================================================

    private static function render_tab_users($roles_data, $cap_groups, $cap_labels)
    {
        if (!self::can_manage_permissions()) {
            echo '<div class="notice notice-error"><p>Você não possui permissão para gerenciar permissões de usuários.</p></div>';
            return;
        }

        $u_search = isset($_GET['u_s']) ? sanitize_text_field(wp_unslash($_GET['u_s'])) : '';
        $u_role   = isset($_GET['u_role']) ? sanitize_key($_GET['u_role']) : '';
        $u_paged  = isset($_GET['u_paged']) ? max(1, intval($_GET['u_paged'])) : 1;
        $per_page = 20;

        $query_args = array(
            'number'  => $per_page,
            'paged'   => $u_paged,
            'orderby' => 'display_name',
            'order'   => 'ASC',
        );
        if ($u_search !== '') {
            $query_args['search']         = '*' . $u_search . '*';
            $query_args['search_columns'] = array('user_login', 'user_email', 'display_name');
        }
        if ($u_role !== '') {
            $query_args['role'] = $u_role;
        }

        $user_query  = new WP_User_Query($query_args);
        $users       = $user_query->get_results();
        $total_users = $user_query->get_total();
        $total_pages = max(1, (int) ceil($total_users / $per_page));
        ?>
        <div class="wpap-users-layout">
            <!-- Lista e Busca de Usuários -->
            <div class="wpap-card">
                <form method="get" action="<?php echo esc_url(admin_url('admin.php')); ?>" class="wpap-filter-bar">
                    <input type="hidden" name="page" value="wp-auditoria-permissoes" />
                    <input type="hidden" name="tab" value="users" />

                    <div class="wpap-filter-group" style="flex:2;">
                        <label>Buscar Usuário</label>
                        <input type="text" name="u_s" value="<?php echo esc_attr($u_search); ?>" placeholder="Nome, login ou e-mail do usuário..." />
                    </div>

                    <div class="wpap-filter-group">
                        <label>Filtrar por Perfil</label>
                        <select name="u_role">
                            <option value="">Todos os Perfis</option>
                            <?php foreach ($roles_data as $r_slug => $r_info) : ?>
                                <option value="<?php echo esc_attr($r_slug); ?>" <?php selected($u_role, $r_slug); ?>><?php echo esc_html($r_info['name']); ?></option>
                            <?php endforeach; ?>
                        </select>
                    </div>

                    <div class="wpap-filter-actions">
                        <button type="submit" class="button button-primary"><span class="dashicons dashicons-search"></span> Buscar</button>
                        <a href="<?php echo esc_url(admin_url('admin.php?page=wp-auditoria-permissoes&tab=users')); ?>" class="button">Limpar</a>
                    </div>
                </form>

                <div class="wpap-table-responsive">
                    <table class="wpap-table">
                        <thead>
                            <tr>
                                <th width="60">ID</th>
                                <th>Usuário / Nome</th>
                                <th>E-mail</th>
                                <th>Perfis Atribuídos (Roles)</th>
                                <th>Permissões Individuais Extras</th>
                                <th width="120">Status da Conta</th>
                                <th width="180" style="text-align:center;">Ação</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if (empty($users)) : ?>
                                <tr>
                                    <td colspan="7" class="wpap-empty-state">Nenhum usuário encontrado.</td>
                                </tr>
                            <?php else : ?>
                                <?php foreach ($users as $u) :
                                    $u_detail   = WPAP_Permissions::get_user_permissions_detail($u->ID);
                                    $is_locked  = !empty($u_detail['is_locked']);
                                    $g_count    = count($u_detail['direct_granted'] ?? array());
                                    $d_count    = count($u_detail['direct_denied'] ?? array());
                                    ?>
                                    <tr>
                                        <td><strong>#<?php echo intval($u->ID); ?></strong></td>
                                        <td>
                                            <strong><?php echo esc_html($u->display_name ?: $u->user_login); ?></strong>
                                            <span class="wpap-subtext">@<?php echo esc_html($u->user_login); ?></span>
                                        </td>
                                        <td><?php echo esc_html($u->user_email); ?></td>
                                        <td>
                                            <?php if (!empty($u->roles)) : ?>
                                                <?php foreach ($u->roles as $ur) :
                                                    $r_label = isset($roles_data[$ur]) ? $roles_data[$ur]['name'] : $ur;
                                                    ?>
                                                    <span class="wpap-role-tag"><?php echo esc_html($r_label); ?></span>
                                                <?php endforeach; ?>
                                            <?php else : ?>
                                                <span class="wpap-subtext">Sem perfil</span>
                                            <?php endif; ?>
                                        </td>
                                        <td>
                                            <?php if ($g_count === 0 && $d_count === 0) : ?>
                                                <span class="wpap-subtext">Padrão do perfil</span>
                                            <?php else : ?>
                                                <?php if ($g_count > 0) : ?>
                                                    <span class="wpap-badge is-info">+<?php echo intval($g_count); ?> permitida(s)</span>
                                                <?php endif; ?>
                                                <?php if ($d_count > 0) : ?>
                                                    <span class="wpap-badge is-critical">-<?php echo intval($d_count); ?> bloqueada(s)</span>
                                                <?php endif; ?>
                                            <?php endif; ?>
                                        </td>
                                        <td>
                                            <?php if ($is_locked) : ?>
                                                <span class="wpap-badge is-critical" title="<?php echo esc_attr($u_detail['lock_reason']); ?>">🚫 Suspensa</span>
                                            <?php else : ?>
                                                <span class="wpap-badge is-success">✅ Ativa</span>
                                            <?php endif; ?>
                                        </td>
                                        <td style="text-align:center;">
                                            <button type="button" class="button button-primary button-small wpap-btn-manage-user" data-user-id="<?php echo intval($u->ID); ?>">
                                                <span class="dashicons dashicons-admin-network"></span> Gerenciar Permissões
                                            </button>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>

                <?php if ($total_pages > 1) : ?>
                    <div class="wpap-pagination">
                        <span class="wpap-pagination-info">
                            Página <strong><?php echo intval($u_paged); ?></strong> de <strong><?php echo intval($total_pages); ?></strong>
                            (<?php echo number_format_i18n($total_users); ?> usuários)
                        </span>
                        <div class="wpap-pagination-links">
                            <?php
                            echo paginate_links(array(
                                'base'      => add_query_arg('u_paged', '%#%'),
                                'format'    => '',
                                'prev_text' => '&laquo; Anterior',
                                'next_text' => 'Próxima &raquo;',
                                'total'     => $total_pages,
                                'current'   => $u_paged,
                            ));
                            ?>
                        </div>
                    </div>
                <?php endif; ?>
            </div>

            <!-- Painel Editor Individual de Permissões do Usuário (Abre ao clicar em Gerenciar Permissões) -->
            <div id="wpap-user-editor-card" class="wpap-card" style="display:none;margin-top:20px;">
                <div class="wpap-card-header wpap-user-editor-header">
                    <div>
                        <h3 id="wpap-user-editor-title">👤 Gerenciando Permissões do Usuário</h3>
                        <p id="wpap-user-editor-subtitle" class="wpap-subtext"></p>
                    </div>
                    <div style="display:flex;gap:10px;align-items:center;">
                        <button type="button" class="button" id="wpap-btn-close-user-editor">Fechar Painel</button>
                        <button type="button" class="button button-primary button-large" id="wpap-btn-save-user-perms">
                            <span class="dashicons dashicons-saved"></span> Salvar Permissões do Usuário
                        </button>
                    </div>
                </div>

                <div class="wpap-card-body">
                    <input type="hidden" id="wpap-editing-user-id" value="0" />

                    <div class="wpap-user-top-panels">
                        <!-- Painel 1: Múltiplos Perfis (Roles) -->
                        <div class="wpap-subpanel">
                            <h4>1. Perfis Atribuídos ao Usuário (Múltiplos Perfis Permitidos)</h4>
                            <p class="wpap-subtext">Você pode atribuir um ou vários perfis simultaneamente a este usuário:</p>
                            <div class="wpap-user-roles-grid" id="wpap-user-roles-checkboxes">
                                <?php foreach ($roles_data as $r_slug => $r_info) : ?>
                                    <label class="wpap-role-check-item">
                                        <input type="checkbox" class="wpap-user-role-cb" value="<?php echo esc_attr($r_slug); ?>" />
                                        <span><strong><?php echo esc_html($r_info['name']); ?></strong> (<code><?php echo esc_html($r_slug); ?></code>)</span>
                                    </label>
                                <?php endforeach; ?>
                            </div>
                        </div>

                        <!-- Painel 2: Bloqueio / Suspensão Temporária da Conta -->
                        <div class="wpap-subpanel wpap-lock-panel">
                            <h4>2. Controle de Acesso e Suspensão da Conta</h4>
                            <label class="wpap-lock-toggle">
                                <input type="checkbox" id="wpap-user-locked-cb" value="1" />
                                <span><strong>🚫 Suspender / Bloquear Acesso deste Usuário</strong> (impede login e encerra sessões ativas sem excluir o usuário)</span>
                            </label>
                            <div class="wpap-form-field" style="margin-top:10px;">
                                <label>Motivo da Suspensão (opcional, exibido no log de auditoria):</label>
                                <input type="text" id="wpap-user-lock-reason" placeholder="Ex: Férias, desligamento de setor ou revisão de segurança" />
                            </div>
                        </div>
                    </div>

                    <!-- Painel 3: Permissões Granulares Específicas para este Usuário -->
                    <div class="wpap-subpanel" style="margin-top:18px;">
                        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">
                            <div>
                                <h4 style="margin:0;">3. Permissões Granulares Específicas para este Usuário (Sobreposição de Perfil)</h4>
                                <p class="wpap-subtext" style="margin:4px 0 0 0;">
                                    Conceda permissões extras (<strong>✅ Permitir</strong>) ou bloqueie permissões específicas (<strong>🚫 Bloquear</strong>) apenas para este usuário, independentemente do perfil dele:
                                </p>
                            </div>
                            <input type="text" id="wpap-filter-user-caps" placeholder="🔍 Filtrar capacidades do usuário..." class="wpap-cap-search" />
                        </div>

                        <div id="wpap-user-caps-matrix">
                            <?php foreach ($cap_groups as $group_key => $group) :
                                if (empty($group['caps'])) {
                                    continue;
                                }
                                ?>
                                <div class="wpap-cap-group-box">
                                    <div class="wpap-cap-group-header">
                                        <h4><?php echo esc_html($group['label']); ?></h4>
                                    </div>
                                    <div class="wpap-user-cap-grid">
                                        <?php foreach ($group['caps'] as $cap_slug) :
                                            $friendly = $cap_labels[$cap_slug] ?? '';
                                            ?>
                                            <div class="wpap-user-cap-row" data-cap="<?php echo esc_attr($cap_slug); ?>" data-cap-search="<?php echo esc_attr(strtolower($cap_slug . ' ' . $friendly)); ?>">
                                                <div class="wpap-user-cap-info">
                                                    <code class="wpap-cap-slug"><?php echo esc_html($cap_slug); ?></code>
                                                    <?php if ($friendly) : ?>
                                                        <span class="wpap-cap-desc"><?php echo esc_html($friendly); ?></span>
                                                    <?php endif; ?>
                                                    <span class="wpap-inherited-hint" id="wpap-inh-<?php echo esc_attr($cap_slug); ?>"></span>
                                                </div>
                                                <div class="wpap-user-cap-select-wrap">
                                                    <select class="wpap-user-cap-select" data-cap="<?php echo esc_attr($cap_slug); ?>">
                                                        <option value="inherit">Herdar do Perfil</option>
                                                        <option value="grant">✅ Permitir (Extra)</option>
                                                        <option value="deny">🚫 Bloquear</option>
                                                    </select>
                                                </div>
                                            </div>
                                        <?php endforeach; ?>
                                    </div>
                                </div>
                            <?php endforeach; ?>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        <?php
    }

    // =========================================================================
    // ABA 4: CONTROLE DE ACESSO A MENUS DO PAINEL (WP-ADMIN)
    // =========================================================================

    private static function render_tab_menus($roles_data)
    {
        if (!self::can_manage_permissions()) {
            echo '<div class="notice notice-error"><p>Você não possui permissão para gerenciar o acesso aos menus.</p></div>';
            return;
        }

        $catalog = get_option('wpap_admin_menus_catalog', array());
        ?>
        <div class="wpap-card">
            <div class="wpap-card-header" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
                <div>
                    <h3>📋 Controle de Visibilidade e Bloqueio de Menus do Painel (WP-Admin)</h3>
                    <p class="wpap-subtext">Selecione um perfil abaixo e marque quais menus administrativos devem ser <strong>ocultados e bloqueados</strong> para usuários daquele perfil.</p>
                </div>
                <div style="display:flex;gap:10px;align-items:center;">
                    <label for="wpap-menu-role-select"><strong>Perfil:</strong></label>
                    <select id="wpap-menu-role-select">
                        <?php foreach ($roles_data as $r_slug => $r_info) :
                            if ($r_slug === 'administrator') {
                                continue;
                            }
                            ?>
                            <option value="<?php echo esc_attr($r_slug); ?>"><?php echo esc_html($r_info['name']); ?> (<?php echo esc_html($r_slug); ?>)</option>
                        <?php endforeach; ?>
                    </select>
                    <button type="button" class="button button-primary" id="wpap-btn-save-menus">
                        <span class="dashicons dashicons-saved"></span> Salvar Restrições de Menu
                    </button>
                </div>
            </div>

            <div class="wpap-card-body">
                <?php if (empty($catalog)) : ?>
                    <p>O catálogo de menus foi carregado. Recarregue a página para visualizar todos os itens.</p>
                <?php else : ?>
                    <div class="wpap-cap-grid" id="wpap-menus-checkbox-grid">
                        <?php foreach ($catalog as $m_slug => $m_info) : ?>
                            <label class="wpap-cap-checkbox-card">
                                <input type="checkbox" class="wpap-menu-restrict-cb" value="<?php echo esc_attr($m_slug); ?>" />
                                <div class="wpap-cap-card-info">
                                    <strong>🚫 Ocultar / Bloquear: <?php echo esc_html($m_info['title']); ?></strong>
                                    <code class="wpap-cap-slug"><?php echo esc_html($m_slug); ?></code>
                                    <span class="wpap-cap-desc">Capacidade nativa exigida: <?php echo esc_html($m_info['cap']); ?></span>
                                </div>
                            </label>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </div>
        </div>
        <?php
    }

    // =========================================================================
    // ABA 5: CONFIGURAÇÕES E MANUTENÇÃO
    // =========================================================================

    private static function render_tab_settings($settings)
    {
        if (!self::can_manage_permissions()) {
            echo '<div class="notice notice-error"><p>Você não possui permissão para alterar as configurações de auditoria.</p></div>';
            return;
        }
        ?>
        <div class="wpap-settings-grid">
            <div class="wpap-card">
                <div class="wpap-card-header">
                    <h3>⚙️ Configurações Gerais de Auditoria</h3>
                </div>
                <div class="wpap-card-body">
                    <div class="wpap-form-field">
                        <label class="wpap-toggle-line">
                            <input type="checkbox" id="wpap-set-enabled" value="1" <?php checked(!empty($settings['enabled'])); ?> />
                            <strong>Ativar gravação de logs de auditoria em tempo real</strong>
                        </label>
                    </div>
                    <div class="wpap-form-field">
                        <label class="wpap-toggle-line">
                            <input type="checkbox" id="wpap-set-failed-auth" value="1" <?php checked(!empty($settings['log_failed_auth'])); ?> />
                            <span>Registrar tentativas de login mal-sucedidas (ataques de força bruta / erros de senha)</span>
                        </label>
                    </div>
                    <div class="wpap-form-field">
                        <label class="wpap-toggle-line">
                            <input type="checkbox" id="wpap-set-options" value="1" <?php checked(!empty($settings['log_options'])); ?> />
                            <span>Registrar alterações em configurações críticas do WordPress (URL, e-mail admin, registro de usuários)</span>
                        </label>
                    </div>
                    <div class="wpap-form-field">
                        <label class="wpap-toggle-line">
                            <input type="checkbox" id="wpap-set-custom-ajax" value="1" <?php checked(!empty($settings['log_custom_ajax'])); ?> />
                            <span>Habilitar hook de auditoria para ações AJAX de módulos customizados (<code>wpap_audit_custom_ajax</code>)</span>
                        </label>
                    </div>
                    <div class="wpap-form-field" style="max-width:340px;">
                        <label>Período de Retenção Automática (dias)</label>
                        <input type="number" id="wpap-set-retention" value="<?php echo intval($settings['retention_days']); ?>" min="7" max="3650" />
                        <span class="wpap-subtext">Logs mais antigos que este período são removidos automaticamente todos os dias via WP-Cron.</span>
                    </div>
                    <button type="button" class="button button-primary" id="wpap-btn-save-settings">
                        <span class="dashicons dashicons-saved"></span> Salvar Configurações
                    </button>
                </div>
            </div>

            <div class="wpap-card">
                <div class="wpap-card-header">
                    <h3>🧹 Manutenção e Limpeza do Banco de Logs</h3>
                </div>
                <div class="wpap-card-body">
                    <p>Remova registros antigos para manter o banco de dados otimizado ou exporte o histórico em CSV antes de limpar.</p>
                    <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:15px;">
                        <button type="button" class="button wpap-btn-purge" data-days="90">Limpar logs com mais de 90 dias</button>
                        <button type="button" class="button wpap-btn-purge" data-days="30">Limpar logs com mais de 30 dias</button>
                        <button type="button" class="button wpap-btn-danger wpap-btn-purge" data-days="0">Esvaziar Todos os Logs</button>
                    </div>
                </div>
            </div>
        </div>
        <?php
    }

    // =========================================================================
    // ENDPOINTS AJAX E EXPORTAÇÃO CSV
    // =========================================================================

    private static function verify_ajax_permission()
    {
        check_ajax_referer('wpap_admin_nonce', 'nonce');
        if (!self::can_manage_permissions()) {
            wp_send_json_error(array('message' => 'Permissão insuficiente para realizar esta operação.'));
        }
    }

    public static function ajax_save_role_caps()
    {
        self::verify_ajax_permission();

        $role_slug    = isset($_POST['role']) ? sanitize_key($_POST['role']) : '';
        $display_name = isset($_POST['display_name']) ? sanitize_text_field(wp_unslash($_POST['display_name'])) : '';
        $caps         = isset($_POST['caps']) && is_array($_POST['caps']) ? wp_unslash($_POST['caps']) : array();

        $res = WPAP_Permissions::update_role_capabilities($role_slug, $caps, $display_name);
        if (is_wp_error($res)) {
            wp_send_json_error(array('message' => $res->get_error_message()));
        }

        wp_send_json_success(array(
            'message'   => 'Permissões do perfil atualizadas com sucesso!',
            'result'    => $res,
            'rolesData' => WPAP_Permissions::get_all_roles_data(),
        ));
    }

    public static function ajax_create_role()
    {
        self::verify_ajax_permission();

        $slug  = isset($_POST['slug']) ? sanitize_key($_POST['slug']) : '';
        $name  = isset($_POST['name']) ? sanitize_text_field(wp_unslash($_POST['name'])) : '';
        $clone = isset($_POST['clone_from']) ? sanitize_key($_POST['clone_from']) : '';

        $res = WPAP_Permissions::create_custom_role($slug, $name, $clone);
        if (is_wp_error($res)) {
            wp_send_json_error(array('message' => $res->get_error_message()));
        }

        wp_send_json_success(array(
            'message' => 'Novo perfil criado com sucesso!',
            'slug'    => $slug,
        ));
    }

    public static function ajax_delete_role()
    {
        self::verify_ajax_permission();

        $slug = isset($_POST['role']) ? sanitize_key($_POST['role']) : '';
        $res  = WPAP_Permissions::delete_custom_role($slug);
        if (is_wp_error($res)) {
            wp_send_json_error(array('message' => $res->get_error_message()));
        }

        wp_send_json_success(array('message' => 'Perfil excluído com sucesso!'));
    }

    public static function ajax_create_capability()
    {
        self::verify_ajax_permission();

        $cap = isset($_POST['capability']) ? sanitize_key($_POST['capability']) : '';
        $res = WPAP_Permissions::register_custom_capability($cap, true);
        if (is_wp_error($res)) {
            wp_send_json_error(array('message' => $res->get_error_message()));
        }

        wp_send_json_success(array(
            'message'    => 'Capacidade "' . $res . '" registrada e atribuída ao Administrador!',
            'capability' => $res,
        ));
    }

    public static function ajax_get_user_permissions()
    {
        self::verify_ajax_permission();

        $user_id = isset($_POST['user_id']) ? intval($_POST['user_id']) : 0;
        $detail  = WPAP_Permissions::get_user_permissions_detail($user_id);
        if (is_wp_error($detail)) {
            wp_send_json_error(array('message' => $detail->get_error_message()));
        }

        wp_send_json_success($detail);
    }

    public static function ajax_save_user_permissions()
    {
        self::verify_ajax_permission();

        $user_id      = isset($_POST['user_id']) ? intval($_POST['user_id']) : 0;
        $roles        = isset($_POST['roles']) && is_array($_POST['roles']) ? wp_unslash($_POST['roles']) : array();
        $granted_caps = isset($_POST['granted_caps']) && is_array($_POST['granted_caps']) ? wp_unslash($_POST['granted_caps']) : array();
        $denied_caps  = isset($_POST['denied_caps']) && is_array($_POST['denied_caps']) ? wp_unslash($_POST['denied_caps']) : array();
        $is_locked    = !empty($_POST['is_locked']);
        $lock_reason  = isset($_POST['lock_reason']) ? sanitize_text_field(wp_unslash($_POST['lock_reason'])) : '';

        $res = WPAP_Permissions::save_user_permissions($user_id, $roles, $granted_caps, $denied_caps, $is_locked, $lock_reason);
        if (is_wp_error($res)) {
            wp_send_json_error(array('message' => $res->get_error_message()));
        }

        wp_send_json_success(array('message' => 'Permissões individuais do usuário salvas com sucesso!'));
    }

    public static function ajax_save_menu_restrictions()
    {
        self::verify_ajax_permission();

        $role  = isset($_POST['role']) ? sanitize_key($_POST['role']) : '';
        $menus = isset($_POST['menus']) && is_array($_POST['menus'])
            ? array_values(array_filter(array_map('sanitize_text_field', wp_unslash($_POST['menus']))))
            : array();

        if ($role === '' || $role === 'administrator') {
            wp_send_json_error(array('message' => 'Selecione um perfil válido para configurar restrições de menu.'));
        }

        $all = get_option('wpap_role_menu_restrictions', array());
        if (!is_array($all)) {
            $all = array();
        }
        $all[$role] = $menus;
        update_option('wpap_role_menu_restrictions', $all);

        WPAP_Logger::log(
            'permissions',
            'role_menu_restrictions_updated',
            sprintf('Restrições de menus administrativos atualizadas para o perfil "%s" (%d menu(s) ocultado(s)).', $role, count($menus)),
            array('role' => $role, 'blocked_menus' => $menus),
            'role',
            $role,
            $role,
            'warning'
        );

        wp_send_json_success(array(
            'message'          => 'Restrições de menus salvas com sucesso para o perfil "' . $role . '"!',
            'menuRestrictions' => $all,
        ));
    }

    public static function ajax_save_settings()
    {
        self::verify_ajax_permission();

        $new_settings = array(
            'enabled'         => !empty($_POST['enabled']) ? 1 : 0,
            'log_failed_auth' => !empty($_POST['log_failed_auth']) ? 1 : 0,
            'log_options'     => !empty($_POST['log_options']) ? 1 : 0,
            'log_custom_ajax' => !empty($_POST['log_custom_ajax']) ? 1 : 0,
            'retention_days'  => max(7, intval($_POST['retention_days'] ?? 180)),
        );

        update_option('wpap_audit_settings', $new_settings);

        WPAP_Logger::log(
            'system',
            'audit_settings_updated',
            'Configurações do módulo de auditoria foram atualizadas.',
            $new_settings,
            'settings',
            0,
            'wpap_audit_settings',
            'info'
        );

        wp_send_json_success(array('message' => 'Configurações salvas com sucesso!'));
    }

    public static function ajax_purge_logs()
    {
        self::verify_ajax_permission();

        $days = isset($_POST['days']) ? intval($_POST['days']) : 90;
        WPAP_Logger::purge_old_logs($days);

        WPAP_Logger::log(
            'system',
            'audit_logs_purged',
            $days > 0 ? sprintf('Limpeza manual executada: removidos logs com mais de %d dias.', $days) : 'Histórico de logs de auditoria foi esvaziado manualmente.',
            array('days' => $days),
            'audit_table',
            0,
            'auditoria_logs',
            'critical'
        );

        wp_send_json_success(array('message' => 'Limpeza de logs concluída com sucesso!'));
    }

    /**
     * Neutraliza células CSV contra ataques de Formula Injection (Excel/LibreOffice)
     */
    private static function sanitize_csv_cell($value)
    {
        $str = (string) $value;
        if ($str !== '' && in_array($str[0], array('=', '+', '-', '@', "\t", "\r"), true)) {
            return "'" . $str;
        }
        return $str;
    }

    /**
     * Exporta os logs filtrados em formato CSV compatível com Excel (UTF-8 com BOM)
     */
    public static function handle_export_csv()
    {
        if (!self::can_view_audit()) {
            wp_die('Acesso negado.');
        }
        check_admin_referer('wpap_export_csv_nonce');

        $base_args = array(
            'search'    => isset($_GET['s_log']) ? sanitize_text_field(wp_unslash($_GET['s_log'])) : '',
            'category'  => isset($_GET['cat']) ? sanitize_key($_GET['cat']) : '',
            'severity'  => isset($_GET['sev']) ? sanitize_key($_GET['sev']) : '',
            'user_id'   => isset($_GET['uid']) ? intval($_GET['uid']) : 0,
            'date_from' => isset($_GET['d_from']) ? sanitize_text_field(wp_unslash($_GET['d_from'])) : '',
            'date_to'   => isset($_GET['d_to']) ? sanitize_text_field(wp_unslash($_GET['d_to'])) : '',
            'per_page'  => 500,
        );

        $filename = 'auditoria-wordpress-' . gmdate('Y-m-d-His') . '.csv';

        nocache_headers();
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . $filename . '"');

        $out = fopen('php://output', 'w');
        // UTF-8 BOM para abertura correta de acentos no Microsoft Excel
        fwrite($out, "\xEF\xBB\xBF");

        fputcsv($out, array(
            'ID', 'Data/Hora', 'ID Usuario', 'Login', 'Email', 'Perfis',
            'IP', 'Categoria', 'Acao', 'Severidade', 'Tipo Objeto', 'ID Objeto',
            'Nome Objeto', 'Descricao', 'URI', 'Metadados JSON'
        ), ';');

        $page      = 1;
        $max_pages = 200; // Limite de segurança: até 100.000 registros por exportação

        do {
            $base_args['page'] = $page;
            $logs_data         = WPAP_Logger::query_logs($base_args);

            foreach ($logs_data['items'] as $row) {
                fputcsv($out, array(
                    $row->id,
                    $row->created_at,
                    $row->user_id,
                    self::sanitize_csv_cell($row->user_login),
                    self::sanitize_csv_cell($row->user_email),
                    self::sanitize_csv_cell($row->user_roles),
                    self::sanitize_csv_cell($row->ip_address),
                    self::sanitize_csv_cell($row->event_category),
                    self::sanitize_csv_cell($row->event_action),
                    self::sanitize_csv_cell($row->severity),
                    self::sanitize_csv_cell($row->object_type),
                    self::sanitize_csv_cell($row->object_id),
                    self::sanitize_csv_cell($row->object_name),
                    self::sanitize_csv_cell($row->description),
                    self::sanitize_csv_cell($row->request_uri),
                    self::sanitize_csv_cell($row->metadata),
                ), ';');
            }

            $page++;
        } while ($page <= $logs_data['total_pages'] && $page <= $max_pages && !empty($logs_data['items']));

        fclose($out);
        exit;
    }
}
