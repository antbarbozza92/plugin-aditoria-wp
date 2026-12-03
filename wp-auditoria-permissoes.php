<?php
/**
 * Plugin Name: WP Auditoria & Gerenciador de Permissões
 * Description: Sistema completo e universal de Auditoria de Eventos (Logs de Segurança, Conteúdo, Autenticação e Sistema) e Gerenciamento Avançado de Permissões, Perfis (Roles), Capacidades (Capabilities), Menus Administrativos e Bloqueio de Usuários para qualquer site WordPress.
 * Version: 1.0.0
 * Author: Antonio B. P. Júnior
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: wp-auditoria-permissoes
 * Requires at least: 5.4
 * Requires PHP: 7.4
 */

if (!defined('ABSPATH')) {
    exit;
}

define('WPAP_VERSION', '1.0.0');
define('WPAP_PLUGIN_FILE', __FILE__);
define('WPAP_PLUGIN_DIR', plugin_dir_path(__FILE__));
define('WPAP_PLUGIN_URL', plugin_dir_url(__FILE__));
define('WPAP_DB_VERSION', '1.0.0');

require_once WPAP_PLUGIN_DIR . 'includes/class-wpap-logger.php';
require_once WPAP_PLUGIN_DIR . 'includes/class-wpap-permissions.php';
require_once WPAP_PLUGIN_DIR . 'includes/class-wpap-admin.php';

/**
 * Classe Principal do Plugin WP Auditoria & Permissões
 */
final class WP_Auditoria_Permissoes
{
    private static $instance = null;

    public static function instance()
    {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct()
    {
        register_activation_hook(WPAP_PLUGIN_FILE, array($this, 'activate'));
        register_deactivation_hook(WPAP_PLUGIN_FILE, array($this, 'deactivate'));
        add_action('plugins_loaded', array($this, 'init'));
        add_action('wp_initialize_site', array($this, 'on_new_multisite_blog'), 900);
        add_filter('plugin_action_links_' . plugin_basename(WPAP_PLUGIN_FILE), array($this, 'plugin_action_links'));
    }

    /**
     * Ativação do plugin: suporta site único e Multisite (network-wide)
     */
    public function activate($network_wide = false)
    {
        if (is_multisite() && $network_wide) {
            $site_ids = get_sites(array('fields' => 'ids', 'number' => 0));
            foreach ($site_ids as $site_id) {
                switch_to_blog((int) $site_id);
                $this->activate_single_site();
                restore_current_blog();
            }
            return;
        }

        $this->activate_single_site();
    }

    /**
     * Inicializa automaticamente um novo subsite criado em rede Multisite
     */
    public function on_new_multisite_blog($new_site)
    {
        if (!function_exists('is_plugin_active_for_network')) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }
        if (is_plugin_active_for_network(plugin_basename(WPAP_PLUGIN_FILE))) {
            switch_to_blog((int) $new_site->blog_id);
            $this->activate_single_site();
            restore_current_blog();
        }
    }

    /**
     * Ativação em um site específico: cria tabela, agenda limpeza e garante capacidades
     */
    private function activate_single_site()
    {
        self::create_tables();
        update_option('wpap_db_version', WPAP_DB_VERSION);

        $admin_role = get_role('administrator');
        if ($admin_role) {
            $admin_role->add_cap('manage_wpap_audit');
            $admin_role->add_cap('manage_wpap_permissions');
        }

        if (!wp_next_scheduled('wpap_daily_log_cleanup')) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', 'wpap_daily_log_cleanup');
        }

        // Registra a ativação do próprio plugin
        WPAP_Logger::log(
            'system',
            'plugin_activated',
            'Plugin WP Auditoria & Gerenciador de Permissões ativado.',
            array('version' => WPAP_VERSION),
            'plugin',
            0,
            'WP Auditoria & Gerenciador de Permissões',
            'info'
        );
    }

    /**
     * Desativação do plugin: remove eventos agendados do WP-Cron
     */
    public function deactivate($network_wide = false)
    {
        if (is_multisite() && $network_wide) {
            $site_ids = get_sites(array('fields' => 'ids', 'number' => 0));
            foreach ($site_ids as $site_id) {
                switch_to_blog((int) $site_id);
                wp_clear_scheduled_hook('wpap_daily_log_cleanup');
                restore_current_blog();
            }
            return;
        }

        wp_clear_scheduled_hook('wpap_daily_log_cleanup');
    }

    /**
     * Cria ou atualiza a tabela de auditoria no banco de dados
     */
    public static function create_tables()
    {
        global $wpdb;
        $table_name = self::get_table_name();
        $charset_collate = $wpdb->get_charset_collate();

        require_once ABSPATH . 'wp-admin/includes/upgrade.php';

        $sql = "CREATE TABLE {$table_name} (
            id BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT,
            created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
            user_id BIGINT(20) UNSIGNED NOT NULL DEFAULT 0,
            user_login VARCHAR(100) NOT NULL DEFAULT '',
            user_email VARCHAR(150) NOT NULL DEFAULT '',
            user_roles VARCHAR(255) NOT NULL DEFAULT '',
            ip_address VARCHAR(64) NOT NULL DEFAULT '',
            user_agent VARCHAR(255) NOT NULL DEFAULT '',
            event_category VARCHAR(50) NOT NULL DEFAULT 'general',
            event_action VARCHAR(80) NOT NULL DEFAULT '',
            severity VARCHAR(20) NOT NULL DEFAULT 'info',
            object_type VARCHAR(60) NOT NULL DEFAULT '',
            object_id VARCHAR(60) NOT NULL DEFAULT '0',
            object_name VARCHAR(255) NOT NULL DEFAULT '',
            description TEXT NOT NULL,
            metadata LONGTEXT NULL,
            request_uri VARCHAR(255) NOT NULL DEFAULT '',
            PRIMARY KEY  (id),
            KEY idx_created_at (created_at),
            KEY idx_user_id (user_id),
            KEY idx_event_category (event_category),
            KEY idx_event_action (event_action),
            KEY idx_severity (severity),
            KEY idx_object_type (object_type)
        ) {$charset_collate};";

        dbDelta($sql);
    }

    /**
     * Nome da tabela de logs no banco
     */
    public static function get_table_name()
    {
        global $wpdb;
        return $wpdb->prefix . 'auditoria_logs';
    }

    /**
     * Inicializa os módulos do plugin
     */
    public function init()
    {
        if (get_option('wpap_db_version') !== WPAP_DB_VERSION) {
            self::create_tables();
            update_option('wpap_db_version', WPAP_DB_VERSION);
        }

        // Garante que o administrador tenha as capacidades do plugin
        $admin_role = get_role('administrator');
        if ($admin_role && (!$admin_role->has_cap('manage_wpap_audit') || !$admin_role->has_cap('manage_wpap_permissions'))) {
            $admin_role->add_cap('manage_wpap_audit');
            $admin_role->add_cap('manage_wpap_permissions');
        }

        if (!wp_next_scheduled('wpap_daily_log_cleanup')) {
            wp_schedule_event(time() + HOUR_IN_SECONDS, 'daily', 'wpap_daily_log_cleanup');
        }

        WPAP_Logger::init();
        WPAP_Permissions::init();
        WPAP_Admin::init();
    }

    /**
     * Links rápidos na tela de plugins do WordPress
     */
    public function plugin_action_links($links)
    {
        $custom_links = array(
            '<a href="' . esc_url(admin_url('admin.php?page=wp-auditoria-permissoes')) . '"><strong>📊 Logs de Auditoria</strong></a>',
            '<a href="' . esc_url(admin_url('admin.php?page=wp-auditoria-permissoes&tab=roles')) . '"><strong>🔐 Permissões & Perfis</strong></a>',
        );
        return array_merge($custom_links, $links);
    }
}

WP_Auditoria_Permissoes::instance();
