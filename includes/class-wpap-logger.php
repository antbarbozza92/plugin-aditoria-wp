<?php
/**
 * Módulo de Coleta e Consulta de Logs de Auditoria Universal
 *
 * @package WPAuditoriaPermissoes
 */

if (!defined('ABSPATH')) {
    exit;
}

class WPAP_Logger
{
    private static $initialized = false;
    private static $old_users_cache = array();

    public static function init()
    {
        if (self::$initialized) {
            return;
        }
        self::$initialized = true;

        // 1. Autenticação e Sessão
        add_action('wp_login', array(__CLASS__, 'on_wp_login'), 10, 2);
        add_action('wp_login_failed', array(__CLASS__, 'on_wp_login_failed'), 10, 1);
        add_action('clear_auth_cookie', array(__CLASS__, 'on_before_logout'), 10);
        add_action('after_password_reset', array(__CLASS__, 'on_password_reset'), 10, 1);
        add_action('retrieve_password', array(__CLASS__, 'on_retrieve_password'), 10, 1);

        // 2. Usuários e Perfis
        add_action('user_register', array(__CLASS__, 'on_user_register'), 10, 1);
        add_filter('wp_pre_insert_user_data', array(__CLASS__, 'cache_user_before_update'), 10, 4);
        add_action('profile_update', array(__CLASS__, 'on_profile_update'), 10, 2);
        add_action('delete_user', array(__CLASS__, 'on_delete_user'), 10, 2);
        add_action('set_user_role', array(__CLASS__, 'on_set_user_role'), 10, 3);
        add_action('add_user_role', array(__CLASS__, 'on_add_user_role'), 10, 2);
        add_action('remove_user_role', array(__CLASS__, 'on_remove_user_role'), 10, 2);

        // 3. Conteúdo (Posts, Páginas e Custom Post Types)
        add_action('transition_post_status', array(__CLASS__, 'on_transition_post_status'), 10, 3);
        add_action('post_updated', array(__CLASS__, 'on_post_updated'), 10, 3);
        add_action('before_delete_post', array(__CLASS__, 'on_before_delete_post'), 10, 2);

        // 4. Biblioteca de Mídia e Arquivos
        add_action('add_attachment', array(__CLASS__, 'on_add_attachment'), 10, 1);
        add_action('edit_attachment', array(__CLASS__, 'on_edit_attachment'), 10, 1);
        add_action('delete_attachment', array(__CLASS__, 'on_delete_attachment'), 10, 1);

        // 5. Taxonomias, Categorias e Menus
        add_action('created_term', array(__CLASS__, 'on_created_term'), 10, 3);
        add_action('edited_term', array(__CLASS__, 'on_edited_term'), 10, 3);
        add_action('pre_delete_term', array(__CLASS__, 'on_pre_delete_term'), 10, 2);
        add_action('wp_update_nav_menu', array(__CLASS__, 'on_update_nav_menu'), 10, 1);

        // 6. Plugins, Temas e Configurações do Sistema
        add_action('activated_plugin', array(__CLASS__, 'on_activated_plugin'), 10, 2);
        add_action('deactivated_plugin', array(__CLASS__, 'on_deactivated_plugin'), 10, 2);
        add_action('switch_theme', array(__CLASS__, 'on_switch_theme'), 10, 3);
        add_action('updated_option', array(__CLASS__, 'on_updated_option'), 10, 3);

        // 7. Hook extensível para ações AJAX customizadas
        add_action('admin_init', array(__CLASS__, 'on_admin_ajax_custom_actions'), 5);

        // 8. Limpeza automática diária conforme retenção configurada (WP-Cron)
        add_action('wpap_daily_log_cleanup', array(__CLASS__, 'run_scheduled_cleanup'));
    }

    /**
     * Registra um evento na tabela de auditoria
     */
    public static function log(
        $category,
        $action,
        $description,
        $metadata = array(),
        $object_type = '',
        $object_id = 0,
        $object_name = '',
        $severity = 'info',
        $override_user = null
    ) {
        global $wpdb;

        $settings = self::get_settings();
        if (empty($settings['enabled'])) {
            return false;
        }

        $table = WP_Auditoria_Permissoes::get_table_name();

        $user_id    = 0;
        $user_login = 'visitante';
        $user_email = '';
        $user_roles = '';

        if ($override_user instanceof WP_User && $override_user->ID > 0) {
            $user_id    = (int) $override_user->ID;
            $user_login = (string) $override_user->user_login;
            $user_email = (string) $override_user->user_email;
            $user_roles = implode(', ', (array) $override_user->roles);
        } elseif (function_exists('wp_get_current_user')) {
            $current = wp_get_current_user();
            if ($current && $current->ID > 0) {
                $user_id    = (int) $current->ID;
                $user_login = (string) $current->user_login;
                $user_email = (string) $current->user_email;
                $user_roles = implode(', ', (array) $current->roles);
            }
        }

        if (!empty($metadata['_actor_login']) && $user_id === 0) {
            $user_login = sanitize_text_field($metadata['_actor_login']);
        }

        $ip_address  = self::get_client_ip();
        $user_agent  = isset($_SERVER['HTTP_USER_AGENT']) ? substr(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])), 0, 250) : '';
        $request_uri = isset($_SERVER['REQUEST_URI']) ? substr(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])), 0, 250) : '';

        $meta_json = null;
        if (!empty($metadata)) {
            $flags = JSON_UNESCAPED_UNICODE;
            if (defined('JSON_INVALID_UTF8_SUBSTITUTE')) {
                $flags |= JSON_INVALID_UTF8_SUBSTITUTE;
            }
            $meta_json = wp_json_encode($metadata, $flags);
        }

        $data = array(
            'created_at'     => current_time('mysql'),
            'user_id'        => $user_id,
            'user_login'     => substr($user_login, 0, 100),
            'user_email'     => substr($user_email, 0, 150),
            'user_roles'     => substr($user_roles, 0, 250),
            'ip_address'     => substr($ip_address, 0, 64),
            'user_agent'     => $user_agent,
            'event_category' => substr(sanitize_key($category), 0, 50),
            'event_action'   => substr(sanitize_key($action), 0, 80),
            'severity'       => in_array($severity, array('info', 'warning', 'critical'), true) ? $severity : 'info',
            'object_type'    => substr(sanitize_text_field((string) $object_type), 0, 60),
            'object_id'      => substr(sanitize_text_field((string) $object_id), 0, 60),
            'object_name'    => substr(sanitize_text_field((string) $object_name), 0, 250),
            'description'    => wp_kses_post((string) $description),
            'metadata'       => $meta_json,
            'request_uri'    => $request_uri,
        );
        $formats = array('%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s');

        $prev_suppress = $wpdb->suppress_errors(true);
        $inserted      = $wpdb->insert($table, $data, $formats);

        if ($inserted === false) {
            WP_Auditoria_Permissoes::create_tables();
            $wpdb->insert($table, $data, $formats);
        }
        $wpdb->suppress_errors($prev_suppress);

        return (int) $wpdb->insert_id;
    }

    /**
     * Captura o IP real do cliente (suporta proxies reversos e Cloudflare)
     */
    public static function get_client_ip()
    {
        $headers = array(
            'HTTP_CF_CONNECTING_IP',
            'HTTP_X_REAL_IP',
            'HTTP_X_FORWARDED_FOR',
            'REMOTE_ADDR',
        );
        $detected_ip = '0.0.0.0';
        foreach ($headers as $header) {
            if (!empty($_SERVER[$header])) {
                $ip_list = explode(',', sanitize_text_field(wp_unslash($_SERVER[$header])));
                $ip = trim($ip_list[0]);
                if (filter_var($ip, FILTER_VALIDATE_IP)) {
                    $detected_ip = $ip;
                    break;
                }
            }
        }
        return (string) apply_filters('wpap_client_ip', $detected_ip);
    }

    /**
     * Configurações padrão do módulo de auditoria
     */
    public static function get_settings()
    {
        $defaults = array(
            'enabled'        => 1,
            'retention_days' => 180,
            'log_failed_auth'=> 1,
            'log_options'    => 1,
            'log_custom_ajax'=> 1,
        );
        $saved = get_option('wpap_audit_settings', array());
        return is_array($saved) ? array_merge($defaults, $saved) : $defaults;
    }

    // =========================================================================
    // HANDLERS DE EVENTOS: AUTENTICAÇÃO
    // =========================================================================

    public static function on_wp_login($user_login, $user)
    {
        self::log(
            'auth',
            'user_login',
            sprintf('Usuário "%s" realizou login no painel.', $user_login),
            array('user_id' => $user->ID, 'roles' => $user->roles),
            'user',
            $user->ID,
            $user->display_name ?: $user_login,
            'info',
            $user
        );
    }

    public static function on_wp_login_failed($username)
    {
        $settings = self::get_settings();
        if (empty($settings['log_failed_auth'])) {
            return;
        }
        $clean_user = sanitize_text_field((string) $username);
        $existing   = get_user_by('login', $clean_user);
        if (!$existing && is_email($clean_user)) {
            $existing = get_user_by('email', $clean_user);
        }

        self::log(
            'auth',
            'login_failed',
            sprintf('Tentativa de login mal-sucedida para o usuário "%s".', $clean_user),
            array(
                '_actor_login'  => $clean_user,
                'user_exists'   => (bool) $existing,
                'targeted_id'   => $existing ? $existing->ID : 0,
            ),
            'user',
            $existing ? $existing->ID : 0,
            $clean_user,
            'warning'
        );
    }

    public static function on_before_logout()
    {
        $user = wp_get_current_user();
        if ($user && $user->ID > 0) {
            self::log(
                'auth',
                'user_logout',
                sprintf('Usuário "%s" encerrou a sessão (logout).', $user->user_login),
                array('user_id' => $user->ID),
                'user',
                $user->ID,
                $user->display_name ?: $user->user_login,
                'info',
                $user
            );
        }
    }

    public static function on_password_reset($user)
    {
        if ($user instanceof WP_User) {
            self::log(
                'auth',
                'password_reset',
                sprintf('Senha redefinida para o usuário "%s".', $user->user_login),
                array('user_id' => $user->ID),
                'user',
                $user->ID,
                $user->user_login,
                'warning',
                $user
            );
        }
    }

    public static function on_retrieve_password($user_login)
    {
        self::log(
            'auth',
            'password_recovery_requested',
            sprintf('Solicitação de recuperação de senha para "%s".', $user_login),
            array('_actor_login' => $user_login),
            'user',
            0,
            $user_login,
            'info'
        );
    }

    // =========================================================================
    // HANDLERS DE EVENTOS: USUÁRIOS E PERFIS
    // =========================================================================

    public static function on_user_register($user_id)
    {
        $new_user = get_userdata($user_id);
        if (!$new_user) {
            return;
        }
        self::log(
            'users',
            'user_created',
            sprintf('Novo usuário cadastrado: "%s" (%s) com perfil [%s].', $new_user->user_login, $new_user->user_email, implode(', ', (array) $new_user->roles)),
            array(
                'user_id'      => $user_id,
                'user_login'   => $new_user->user_login,
                'user_email'   => $new_user->user_email,
                'display_name' => $new_user->display_name,
                'roles'        => $new_user->roles,
            ),
            'user',
            $user_id,
            $new_user->user_login,
            'warning'
        );
    }

    public static function cache_user_before_update($data, $update, $user_id, $userdata = array())
    {
        if ($update && $user_id) {
            $old = get_userdata($user_id);
            if ($old) {
                self::$old_users_cache[$user_id] = array(
                    'user_email'   => $old->user_email,
                    'display_name' => $old->display_name,
                    'user_pass'    => $old->user_pass,
                    'roles'        => $old->roles,
                );
            }
        }
        return $data;
    }

    public static function on_profile_update($user_id, $old_user_data = null)
    {
        $user = get_userdata($user_id);
        if (!$user) {
            return;
        }

        $old = self::$old_users_cache[$user_id] ?? array();
        if (empty($old) && $old_user_data instanceof WP_User) {
            $old = array(
                'user_email'   => $old_user_data->user_email,
                'display_name' => $old_user_data->display_name,
                'user_pass'    => $old_user_data->user_pass,
                'roles'        => $old_user_data->roles,
            );
        }

        $changes = array();
        if (!empty($old['user_email']) && $old['user_email'] !== $user->user_email) {
            $changes['email'] = array('antes' => $old['user_email'], 'depois' => $user->user_email);
        }
        if (!empty($old['display_name']) && $old['display_name'] !== $user->display_name) {
            $changes['nome_exibicao'] = array('antes' => $old['display_name'], 'depois' => $user->display_name);
        }
        if (!empty($old['user_pass']) && $old['user_pass'] !== $user->user_pass) {
            $changes['senha'] = 'Senha alterada';
        }

        $desc = sprintf('Cadastro do usuário "%s" atualizado.', $user->user_login);
        if (isset($changes['senha'])) {
            $desc = sprintf('Senha ou dados de segurança do usuário "%s" foram alterados.', $user->user_login);
        }

        self::log(
            'users',
            'user_updated',
            $desc,
            array('user_id' => $user_id, 'alteracoes' => $changes),
            'user',
            $user_id,
            $user->user_login,
            isset($changes['senha']) || isset($changes['email']) ? 'warning' : 'info'
        );
    }

    public static function on_delete_user($user_id, $reassign = null)
    {
        $target = get_userdata($user_id);
        $login  = $target ? $target->user_login : 'ID #' . $user_id;
        $email  = $target ? $target->user_email : '';
        $roles  = $target ? (array) $target->roles : array();

        self::log(
            'users',
            'user_deleted',
            sprintf('Usuário "%s" (%s) foi excluído do sistema.', $login, $email),
            array(
                'deleted_user_id' => $user_id,
                'user_login'      => $login,
                'user_email'      => $email,
                'roles'           => $roles,
                'reassigned_to'   => $reassign,
            ),
            'user',
            $user_id,
            $login,
            'critical'
        );
    }

    public static function on_set_user_role($user_id, $role, $old_roles = array())
    {
        $target = get_userdata($user_id);
        $login  = $target ? $target->user_login : 'ID #' . $user_id;
        $old_str = !empty($old_roles) ? implode(', ', (array) $old_roles) : 'nenhum';

        if ((array) $old_roles === array($role)) {
            return;
        }

        self::log(
            'permissions',
            'user_role_changed',
            sprintf('Perfil do usuário "%s" alterado de [%s] para [%s].', $login, $old_str, $role ?: 'nenhum'),
            array(
                'user_id'   => $user_id,
                'antes'     => (array) $old_roles,
                'depois'    => $role ? array($role) : array(),
            ),
            'user',
            $user_id,
            $login,
            'warning'
        );
    }

    public static function on_add_user_role($user_id, $role)
    {
        $target = get_userdata($user_id);
        $login  = $target ? $target->user_login : 'ID #' . $user_id;

        self::log(
            'permissions',
            'user_role_added',
            sprintf('Perfil adicional [%s] concedido ao usuário "%s".', $role, $login),
            array('user_id' => $user_id, 'role_added' => $role),
            'user',
            $user_id,
            $login,
            'warning'
        );
    }

    public static function on_remove_user_role($user_id, $role)
    {
        $target = get_userdata($user_id);
        $login  = $target ? $target->user_login : 'ID #' . $user_id;

        self::log(
            'permissions',
            'user_role_removed',
            sprintf('Perfil [%s] removido do usuário "%s".', $role, $login),
            array('user_id' => $user_id, 'role_removed' => $role),
            'user',
            $user_id,
            $login,
            'warning'
        );
    }

    // =========================================================================
    // HANDLERS DE EVENTOS: CONTEÚDO (POSTS, PÁGINAS E CUSTOM POST TYPES)
    // =========================================================================

    private static function is_ignored_post_type($post_type)
    {
        $ignored = array(
            'revision',
            'nav_menu_item',
            'customize_changeset',
            'oembed_cache',
            'user_request',
            'wp_global_styles',
            'wp_navigation',
            'wp_template',
            'wp_template_part',
        );
        return in_array($post_type, $ignored, true);
    }

    public static function on_transition_post_status($new_status, $old_status, $post)
    {
        if (!($post instanceof WP_Post) || self::is_ignored_post_type($post->post_type)) {
            return;
        }
        if ($new_status === 'auto-draft' || $new_status === 'inherit') {
            return;
        }
        if ($old_status === $new_status) {
            return;
        }

        $pt_obj   = get_post_type_object($post->post_type);
        $pt_label = ($pt_obj && !empty($pt_obj->labels->singular_name)) ? $pt_obj->labels->singular_name : $post->post_type;
        $title    = $post->post_title ?: '(Sem título #' . $post->ID . ')';

        $action   = 'post_status_changed';
        $severity = 'info';

        if (($old_status === 'auto-draft' || $old_status === 'new') && $new_status === 'publish') {
            $action = 'post_published';
            $desc   = sprintf('%s "%s" foi criado e publicado.', $pt_label, $title);
        } elseif ($old_status !== 'publish' && $new_status === 'publish') {
            $action = 'post_published';
            $desc   = sprintf('%s "%s" foi publicado (status anterior: %s).', $pt_label, $title, $old_status);
        } elseif ($new_status === 'trash') {
            $action   = 'post_trashed';
            $severity = 'warning';
            $desc     = sprintf('%s "%s" foi movido para a lixeira.', $pt_label, $title);
        } elseif ($old_status === 'trash') {
            $action   = 'post_restored';
            $desc     = sprintf('%s "%s" foi restaurado da lixeira.', $pt_label, $title);
        } elseif ($old_status === 'auto-draft' || $old_status === 'new') {
            $action = 'post_created';
            $desc   = sprintf('%s "%s" foi criado com status "%s".', $pt_label, $title, $new_status);
        } else {
            $desc = sprintf('Status de %s "%s" alterado de "%s" para "%s".', $pt_label, $title, $old_status, $new_status);
        }

        self::log(
            'content',
            $action,
            $desc,
            array(
                'post_id'    => $post->ID,
                'post_type'  => $post->post_type,
                'old_status' => $old_status,
                'new_status' => $new_status,
                'permalink'  => get_permalink($post->ID),
            ),
            $post->post_type,
            $post->ID,
            $title,
            $severity
        );
    }

    public static function on_post_updated($post_ID, $post_after, $post_before)
    {
        if (!($post_after instanceof WP_Post) || !($post_before instanceof WP_Post)) {
            return;
        }
        if (self::is_ignored_post_type($post_after->post_type)) {
            return;
        }
        // Se mudou status, o transition_post_status já registrou
        if ($post_after->post_status !== $post_before->post_status) {
            return;
        }
        if ($post_after->post_status === 'auto-draft') {
            return;
        }

        $changes = array();
        if ($post_before->post_title !== $post_after->post_title) {
            $changes['titulo'] = array('antes' => $post_before->post_title, 'depois' => $post_after->post_title);
        }
        if ($post_before->post_name !== $post_after->post_name) {
            $changes['slug'] = array('antes' => $post_before->post_name, 'depois' => $post_after->post_name);
        }
        if ($post_before->post_content !== $post_after->post_content) {
            $changes['conteudo'] = array(
                'tamanho_antes'  => strlen($post_before->post_content),
                'tamanho_depois' => strlen($post_after->post_content),
            );
        }
        if ((int) $post_before->post_author !== (int) $post_after->post_author) {
            $changes['autor'] = array('antes' => $post_before->post_author, 'depois' => $post_after->post_author);
        }

        if (empty($changes)) {
            return;
        }

        $pt_obj   = get_post_type_object($post_after->post_type);
        $pt_label = ($pt_obj && !empty($pt_obj->labels->singular_name)) ? $pt_obj->labels->singular_name : $post_after->post_type;
        $title    = $post_after->post_title ?: '(Sem título #' . $post_ID . ')';

        self::log(
            'content',
            'post_updated',
            sprintf('%s "%s" foi editado (campos alterados: %s).', $pt_label, $title, implode(', ', array_keys($changes))),
            array(
                'post_id'    => $post_ID,
                'post_type'  => $post_after->post_type,
                'alteracoes' => $changes,
            ),
            $post_after->post_type,
            $post_ID,
            $title,
            'info'
        );
    }

    public static function on_before_delete_post($post_id, $post = null)
    {
        if (!($post instanceof WP_Post)) {
            $post = get_post($post_id);
        }
        if (!$post || self::is_ignored_post_type($post->post_type) || $post->post_status === 'auto-draft') {
            return;
        }

        $pt_obj   = get_post_type_object($post->post_type);
        $pt_label = ($pt_obj && !empty($pt_obj->labels->singular_name)) ? $pt_obj->labels->singular_name : $post->post_type;
        $title    = $post->post_title ?: '(Sem título #' . $post_id . ')';

        self::log(
            'content',
            'post_deleted',
            sprintf('%s "%s" (ID #%d) foi excluído permanentemente.', $pt_label, $title, $post_id),
            array(
                'post_id'   => $post_id,
                'post_type' => $post->post_type,
                'title'     => $title,
            ),
            $post->post_type,
            $post_id,
            $title,
            'critical'
        );
    }

    // =========================================================================
    // HANDLERS DE EVENTOS: MÍDIA E ANEXOS
    // =========================================================================

    public static function on_add_attachment($post_id)
    {
        $att  = get_post($post_id);
        $file = get_attached_file($post_id);
        $name = $att ? $att->post_title : basename((string) $file);

        self::log(
            'media',
            'media_uploaded',
            sprintf('Novo arquivo enviado para a Biblioteca de Mídia: "%s".', $name),
            array(
                'attachment_id' => $post_id,
                'file'          => basename((string) $file),
                'mime_type'     => $att ? $att->post_mime_type : '',
                'url'           => wp_get_attachment_url($post_id),
            ),
            'attachment',
            $post_id,
            $name,
            'info'
        );
    }

    public static function on_edit_attachment($post_id)
    {
        $att  = get_post($post_id);
        $name = $att ? $att->post_title : 'Anexo #' . $post_id;

        self::log(
            'media',
            'media_updated',
            sprintf('Dados do arquivo de mídia "%s" foram atualizados.', $name),
            array('attachment_id' => $post_id),
            'attachment',
            $post_id,
            $name,
            'info'
        );
    }

    public static function on_delete_attachment($post_id)
    {
        $att  = get_post($post_id);
        $file = get_attached_file($post_id);
        $name = $att ? $att->post_title : basename((string) $file);

        self::log(
            'media',
            'media_deleted',
            sprintf('Arquivo de mídia "%s" foi excluído.', $name),
            array(
                'attachment_id' => $post_id,
                'file'          => basename((string) $file),
            ),
            'attachment',
            $post_id,
            $name,
            'warning'
        );
    }

    // =========================================================================
    // HANDLERS DE EVENTOS: TAXONOMIAS E MENUS
    // =========================================================================

    public static function on_created_term($term_id, $tt_id, $taxonomy)
    {
        if ($taxonomy === 'nav_menu') {
            return;
        }
        $term = get_term($term_id, $taxonomy);
        $name = ($term && !is_wp_error($term)) ? $term->name : 'Termo #' . $term_id;

        self::log(
            'taxonomy',
            'term_created',
            sprintf('Termo "%s" criado na taxonomia "%s".', $name, $taxonomy),
            array('term_id' => $term_id, 'taxonomy' => $taxonomy),
            $taxonomy,
            $term_id,
            $name,
            'info'
        );
    }

    public static function on_edited_term($term_id, $tt_id, $taxonomy)
    {
        if ($taxonomy === 'nav_menu') {
            return;
        }
        $term = get_term($term_id, $taxonomy);
        $name = ($term && !is_wp_error($term)) ? $term->name : 'Termo #' . $term_id;

        self::log(
            'taxonomy',
            'term_updated',
            sprintf('Termo "%s" atualizado na taxonomia "%s".', $name, $taxonomy),
            array('term_id' => $term_id, 'taxonomy' => $taxonomy),
            $taxonomy,
            $term_id,
            $name,
            'info'
        );
    }

    public static function on_pre_delete_term($term_id, $taxonomy)
    {
        if ($taxonomy === 'nav_menu') {
            return;
        }
        $term = get_term($term_id, $taxonomy);
        $name = ($term && !is_wp_error($term)) ? $term->name : 'Termo #' . $term_id;

        self::log(
            'taxonomy',
            'term_deleted',
            sprintf('Termo "%s" excluído da taxonomia "%s".', $name, $taxonomy),
            array('term_id' => $term_id, 'taxonomy' => $taxonomy),
            $taxonomy,
            $term_id,
            $name,
            'warning'
        );
    }

    public static function on_update_nav_menu($menu_id)
    {
        $menu = wp_get_nav_menu_object($menu_id);
        $name = $menu ? $menu->name : 'Menu #' . $menu_id;

        self::log(
            'system',
            'nav_menu_updated',
            sprintf('Menu de navegação "%s" foi atualizado.', $name),
            array('menu_id' => $menu_id, 'menu_name' => $name),
            'nav_menu',
            $menu_id,
            $name,
            'info'
        );
    }

    // =========================================================================
    // HANDLERS DE EVENTOS: PLUGINS, TEMAS E OPÇÕES DO SISTEMA
    // =========================================================================

    public static function on_activated_plugin($plugin, $network_wide = false)
    {
        self::log(
            'system',
            'plugin_activated',
            sprintf('Plugin "%s" foi ativado.', $plugin),
            array('plugin' => $plugin, 'network_wide' => (bool) $network_wide),
            'plugin',
            0,
            $plugin,
            'warning'
        );
    }

    public static function on_deactivated_plugin($plugin, $network_wide = false)
    {
        self::log(
            'system',
            'plugin_deactivated',
            sprintf('Plugin "%s" foi desativado.', $plugin),
            array('plugin' => $plugin, 'network_wide' => (bool) $network_wide),
            'plugin',
            0,
            $plugin,
            'warning'
        );
    }

    public static function on_switch_theme($new_name, $new_theme, $old_theme = null)
    {
        $old_name = ($old_theme instanceof WP_Theme) ? $old_theme->get('Name') : '';
        self::log(
            'system',
            'theme_switched',
            sprintf('Tema ativo alterado para "%s".', $new_name),
            array('novo_tema' => $new_name, 'tema_anterior' => $old_name),
            'theme',
            0,
            $new_name,
            'warning'
        );
    }

    public static function on_updated_option($option, $old_value, $value)
    {
        $settings = self::get_settings();
        if (empty($settings['log_options'])) {
            return;
        }

        $watched_options = array(
            'blogname'            => 'Título do Site',
            'blogdescription'     => 'Descrição do Site',
            'siteurl'             => 'Endereço do WordPress (URL)',
            'home'                => 'Endereço do Site (URL)',
            'admin_email'         => 'E-mail do Administrador',
            'users_can_register'  => 'Qualquer pessoa pode se registrar',
            'default_role'        => 'Função padrão para novos usuários',
            'permalink_structure' => 'Estrutura de Links Permanentes',
            'blog_public'         => 'Visibilidade nos mecanismos de busca',
            'template'            => 'Tema Principal',
            'stylesheet'          => 'Folha de Estilo do Tema',
        );

        if (!isset($watched_options[$option]) || $old_value === $value) {
            return;
        }

        self::log(
            'system',
            'option_updated',
            sprintf('Configuração do sistema "%s" (%s) foi alterada.', $watched_options[$option], $option),
            array(
                'option' => $option,
                'antes'  => is_scalar($old_value) ? (string) $old_value : wp_json_encode($old_value),
                'depois' => is_scalar($value) ? (string) $value : wp_json_encode($value),
            ),
            'option',
            0,
            $option,
            in_array($option, array('siteurl', 'home', 'admin_email', 'users_can_register', 'default_role'), true) ? 'critical' : 'warning'
        );
    }

    // =========================================================================
    // HOOK EXTENSÍVEL PARA AÇÕES AJAX DE MÓDULOS CUSTOMIZADOS
    // =========================================================================

    public static function on_admin_ajax_custom_actions()
    {
        if (!defined('DOING_AJAX') || !DOING_AJAX) {
            return;
        }
        $settings = self::get_settings();
        if (empty($settings['log_custom_ajax'])) {
            return;
        }

        $ajax_action = isset($_REQUEST['action']) ? sanitize_text_field(wp_unslash($_REQUEST['action'])) : '';
        if ($ajax_action === '' || strpos($ajax_action, 'wpap_') === 0 || $ajax_action === 'heartbeat') {
            return;
        }

        /**
         * Permite que temas ou plugins de terceiros registrem eventos de auditoria
         * para ações AJAX customizadas usando WPAP_Logger::log().
         *
         * @param string $ajax_action Nome da action AJAX recebida na requisição.
         */
        do_action('wpap_audit_custom_ajax', $ajax_action);
    }

    // =========================================================================
    // CONSULTA, ESTATÍSTICAS E LIMPEZA DE LOGS
    // =========================================================================

    public static function query_logs($args = array())
    {
        global $wpdb;
        $table = WP_Auditoria_Permissoes::get_table_name();

        $defaults = array(
            'search'    => '',
            'category'  => '',
            'severity'  => '',
            'user_id'   => 0,
            'date_from' => '',
            'date_to'   => '',
            'page'      => 1,
            'per_page'  => 25,
        );
        $args = array_merge($defaults, $args);

        $where  = array('1=1');
        $values = array();

        if (!empty($args['search'])) {
            $like = '%' . $wpdb->esc_like($args['search']) . '%';
            $where[]  = '(description LIKE %s OR user_login LIKE %s OR object_name LIKE %s OR ip_address LIKE %s OR event_action LIKE %s)';
            $values[] = $like;
            $values[] = $like;
            $values[] = $like;
            $values[] = $like;
            $values[] = $like;
        }

        if (!empty($args['category'])) {
            $where[]  = 'event_category = %s';
            $values[] = sanitize_key($args['category']);
        }

        if (!empty($args['severity'])) {
            $where[]  = 'severity = %s';
            $values[] = sanitize_key($args['severity']);
        }

        if (!empty($args['user_id'])) {
            $where[]  = 'user_id = %d';
            $values[] = intval($args['user_id']);
        }

        if (!empty($args['date_from']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $args['date_from'])) {
            $where[]  = 'created_at >= %s';
            $values[] = $args['date_from'] . ' 00:00:00';
        }

        if (!empty($args['date_to']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $args['date_to'])) {
            $where[]  = 'created_at <= %s';
            $values[] = $args['date_to'] . ' 23:59:59';
        }

        $where_sql = implode(' AND ', $where);

        $count_sql = "SELECT COUNT(*) FROM {$table} WHERE {$where_sql}";
        $total = !empty($values)
            ? (int) $wpdb->get_var($wpdb->prepare($count_sql, $values))
            : (int) $wpdb->get_var($count_sql);

        $page     = max(1, intval($args['page']));
        $per_page = max(1, min(500, intval($args['per_page'])));
        $offset   = ($page - 1) * $per_page;

        $query_sql = "SELECT * FROM {$table} WHERE {$where_sql} ORDER BY id DESC LIMIT %d OFFSET %d";
        $query_values = array_merge($values, array($per_page, $offset));
        $items = $wpdb->get_results($wpdb->prepare($query_sql, $query_values));

        return array(
            'items'       => is_array($items) ? $items : array(),
            'total'       => $total,
            'page'        => $page,
            'per_page'    => $per_page,
            'total_pages' => max(1, (int) ceil($total / $per_page)),
        );
    }

    public static function get_stats()
    {
        global $wpdb;
        $table = WP_Auditoria_Permissoes::get_table_name();
        $today = current_time('Y-m-d') . ' 00:00:00';

        $prev_suppress  = $wpdb->suppress_errors(true);
        $total_logs     = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$table}");
        $today_logs     = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$table} WHERE created_at >= %s", $today));
        $failed_logins  = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$table} WHERE event_action = 'login_failed'");
        $perm_changes   = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$table} WHERE event_category = 'permissions'");
        $critical_count = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$table} WHERE severity IN ('warning', 'critical')");
        $wpdb->suppress_errors($prev_suppress);

        return array(
            'total'          => $total_logs,
            'today'          => $today_logs,
            'failed_logins'  => $failed_logins,
            'perm_changes'   => $perm_changes,
            'alerts'         => $critical_count,
        );
    }

    public static function purge_old_logs($days = 0)
    {
        global $wpdb;
        $table = WP_Auditoria_Permissoes::get_table_name();

        if ($days <= 0) {
            return $wpdb->query("TRUNCATE TABLE {$table}");
        }

        $cutoff = wp_date('Y-m-d H:i:s', time() - ($days * DAY_IN_SECONDS));
        return $wpdb->query($wpdb->prepare("DELETE FROM {$table} WHERE created_at < %s", $cutoff));
    }

    /**
     * Executa a limpeza automática diária de logs conforme o período de retenção configurado
     */
    public static function run_scheduled_cleanup()
    {
        $settings = self::get_settings();
        $days     = isset($settings['retention_days']) ? intval($settings['retention_days']) : 180;
        if ($days < 7) {
            return;
        }

        $deleted = self::purge_old_logs($days);
        if (is_int($deleted) && $deleted > 0) {
            self::log(
                'system',
                'audit_logs_auto_purged',
                sprintf('Limpeza automática diária executada: %d registro(s) com mais de %d dias removido(s).', $deleted, $days),
                array('deleted' => $deleted, 'retention_days' => $days),
                'audit_table',
                0,
                'auditoria_logs',
                'info'
            );
        }
    }
}
