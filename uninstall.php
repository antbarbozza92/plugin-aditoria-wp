<?php
/**
 * Script de desinstalação limpa do plugin WP Auditoria & Gerenciador de Permissões.
 * Executado automaticamente pelo WordPress quando o plugin é excluído pelo painel.
 *
 * @package WPAuditoriaPermissoes
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

if (!function_exists('wpap_uninstall_single_site')) {
    function wpap_uninstall_single_site()
    {
        global $wpdb;

        // 1. Remove agendamentos do WP-Cron
        wp_clear_scheduled_hook('wpap_daily_log_cleanup');

        // 2. Remove tabela de logs de auditoria
        $table_name = $wpdb->prefix . 'auditoria_logs';
        $wpdb->query("DROP TABLE IF EXISTS {$table_name}");

        // 3. Remove opções criadas pelo plugin
        delete_option('wpap_db_version');
        delete_option('wpap_audit_settings');
        delete_option('wpap_custom_capabilities');
        delete_option('wpap_admin_menus_catalog');
        delete_option('wpap_role_menu_restrictions');

        // 4. Remove capacidades do plugin atribuídas aos perfis
        $wp_roles = wp_roles();
        if ($wp_roles && !empty($wp_roles->roles)) {
            foreach (array_keys($wp_roles->roles) as $role_slug) {
                $role = get_role($role_slug);
                if ($role) {
                    $role->remove_cap('manage_wpap_audit');
                    $role->remove_cap('manage_wpap_permissions');
                }
            }
        }
    }
}

global $wpdb;

if (is_multisite()) {
    $site_ids = get_sites(array('fields' => 'ids', 'number' => 0));
    foreach ($site_ids as $site_id) {
        switch_to_blog((int) $site_id);
        wpap_uninstall_single_site();
        restore_current_blog();
    }
} else {
    wpap_uninstall_single_site();
}

// Remove metadados globais de bloqueio/suspensão de usuários (usermeta é compartilhado na rede)
$wpdb->delete($wpdb->usermeta, array('meta_key' => '_wpap_user_locked'), array('%s'));
$wpdb->delete($wpdb->usermeta, array('meta_key' => '_wpap_user_lock_reason'), array('%s'));
