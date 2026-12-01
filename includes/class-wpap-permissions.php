<?php
/**
 * Módulo Universal de Gerenciamento de Perfis (Roles), Capacidades (Capabilities),
 * Permissões Individuais por Usuário, Bloqueio de Conta e Restrição de Menus do WP-Admin.
 *
 * @package WPAuditoriaPermissoes
 */

if (!defined('ABSPATH')) {
    exit;
}

class WPAP_Permissions
{
    private static $initialized = false;

    public static function init()
    {
        if (self::$initialized) {
            return;
        }
        self::$initialized = true;

        // 1. Filtro de capacidades em tempo real (aplica bloqueios explícitos por usuário e contas suspensas)
        add_filter('user_has_cap', array(__CLASS__, 'filter_user_has_cap'), 9999, 4);

        // 2. Bloqueio de login para contas suspensas
        add_filter('authenticate', array(__CLASS__, 'check_locked_user_on_login'), 999, 3);

        // 3. Captura e aplica restrições de menus administrativos por perfil
        add_action('admin_menu', array(__CLASS__, 'capture_and_restrict_admin_menus'), 9999);
        add_action('admin_init', array(__CLASS__, 'enforce_restricted_menu_access'), 1);
    }

    /**
     * Aplica bloqueios de capacidades negadas individualmente e suspensões de conta
     */
    public static function filter_user_has_cap($allcaps, $caps, $args, $user)
    {
        if (!($user instanceof WP_User) || $user->ID <= 0) {
            return $allcaps;
        }

        // Se o usuário estiver suspenso/bloqueado, remove capacidades administrativas
        $is_locked = get_user_meta($user->ID, '_wpap_user_locked', true);
        if (!empty($is_locked)) {
            return array();
        }

        // Respeita capacidades explicitamente negadas (valor false no array $user->caps)
        if (!empty($user->caps) && is_array($user->caps)) {
            foreach ($user->caps as $cap_key => $cap_val) {
                if ($cap_val === false) {
                    $allcaps[$cap_key] = false;
                } elseif ($cap_val === true) {
                    $allcaps[$cap_key] = true;
                }
            }
        }

        return $allcaps;
    }

    /**
     * Impede o login de usuários temporariamente suspensos/bloqueados
     */
    public static function check_locked_user_on_login($user, $username, $password)
    {
        if ($user instanceof WP_User && $user->ID > 0) {
            $is_locked = get_user_meta($user->ID, '_wpap_user_locked', true);
            if (!empty($is_locked)) {
                $reason = get_user_meta($user->ID, '_wpap_user_lock_reason', true);
                WPAP_Logger::log(
                    'auth',
                    'locked_user_login_attempt',
                    sprintf('Tentativa de login bloqueada: conta do usuário "%s" está suspensa.', $user->user_login),
                    array('user_id' => $user->ID, 'reason' => $reason),
                    'user',
                    $user->ID,
                    $user->user_login,
                    'warning',
                    $user
                );
                return new WP_Error(
                    'wpap_user_locked',
                    '<strong>Acesso Bloqueado:</strong> Sua conta está temporariamente suspensa pelo administrador do sistema.'
                    . ($reason ? ' Motivo: ' . esc_html($reason) : '')
                );
            }
        }
        return $user;
    }

    /**
     * Descobre e organiza TODAS as capacidades (Capabilities) existentes em qualquer site WordPress
     */
    public static function get_all_capabilities_grouped()
    {
        $groups = array(
            'posts' => array(
                'label' => '📝 Posts e Artigos',
                'caps'  => array(
                    'edit_posts', 'edit_others_posts', 'edit_published_posts', 'edit_private_posts',
                    'publish_posts', 'delete_posts', 'delete_others_posts', 'delete_published_posts',
                    'delete_private_posts', 'read_private_posts', 'manage_categories', 'moderate_comments',
                ),
            ),
            'pages' => array(
                'label' => '📄 Páginas Institucionais',
                'caps'  => array(
                    'edit_pages', 'edit_others_pages', 'edit_published_pages', 'edit_private_pages',
                    'publish_pages', 'delete_pages', 'delete_others_pages', 'delete_published_pages',
                    'delete_private_pages', 'read_private_pages',
                ),
            ),
            'media' => array(
                'label' => '🖼️ Mídia e Uploads',
                'caps'  => array(
                    'upload_files', 'unfiltered_upload',
                ),
            ),
            'users' => array(
                'label' => '👥 Usuários e Permissões',
                'caps'  => array(
                    'list_users', 'create_users', 'edit_users', 'delete_users', 'promote_users',
                    'remove_users', 'manage_wpap_audit', 'manage_wpap_permissions',
                ),
            ),
            'appearance' => array(
                'label' => '🎨 Aparência, Temas e Menus',
                'caps'  => array(
                    'switch_themes', 'edit_theme_options', 'edit_themes', 'install_themes',
                    'update_themes', 'delete_themes', 'customize',
                ),
            ),
            'plugins' => array(
                'label' => '🔌 Plugins e Atualizações',
                'caps'  => array(
                    'activate_plugins', 'edit_plugins', 'install_plugins', 'update_plugins',
                    'delete_plugins', 'update_core',
                ),
            ),
            'system' => array(
                'label' => '⚙️ Configurações e Sistema',
                'caps'  => array(
                    'read', 'manage_options', 'import', 'export', 'unfiltered_html',
                    'edit_dashboard', 'view_site_health_checks', 'manage_links',
                ),
            ),
            'cpt' => array(
                'label' => '🗂️ Tipos de Conteúdo Customizados (CPTs & Taxonomias)',
                'caps'  => array(),
            ),
            'custom_plugins' => array(
                'label' => '🧩 Módulos e Plugins Instalados',
                'caps'  => array(),
            ),
        );

        $known_caps = array();
        foreach ($groups as $g) {
            foreach ($g['caps'] as $c) {
                $known_caps[$c] = true;
            }
        }

        // 1. Coleta capacidades de todos os Custom Post Types registrados no site
        $post_types = get_post_types(array(), 'objects');
        if (is_array($post_types)) {
            foreach ($post_types as $pt) {
                if (!empty($pt->cap) && is_object($pt->cap)) {
                    foreach ((array) $pt->cap as $cap_name) {
                        if (is_string($cap_name) && $cap_name !== '' && !isset($known_caps[$cap_name]) && strpos($cap_name, 'level_') !== 0) {
                            $groups['cpt']['caps'][] = $cap_name;
                            $known_caps[$cap_name]   = true;
                        }
                    }
                }
            }
        }

        // 2. Coleta capacidades de todas as Taxonomias registradas no site
        $taxonomies = get_taxonomies(array(), 'objects');
        if (is_array($taxonomies)) {
            foreach ($taxonomies as $tax) {
                if (!empty($tax->cap) && is_object($tax->cap)) {
                    foreach ((array) $tax->cap as $cap_name) {
                        if (is_string($cap_name) && $cap_name !== '' && !isset($known_caps[$cap_name]) && strpos($cap_name, 'level_') !== 0) {
                            $groups['cpt']['caps'][] = $cap_name;
                            $known_caps[$cap_name]   = true;
                        }
                    }
                }
            }
        }

        // 3. Coleta todas as capacidades presentes nos Roles existentes no banco
        $wp_roles = wp_roles();
        if ($wp_roles && !empty($wp_roles->roles)) {
            foreach ($wp_roles->roles as $role_data) {
                if (!empty($role_data['capabilities']) && is_array($role_data['capabilities'])) {
                    foreach ($role_data['capabilities'] as $cap_name => $val) {
                        if (!isset($known_caps[$cap_name]) && strpos($cap_name, 'level_') !== 0) {
                            $groups['custom_plugins']['caps'][] = $cap_name;
                            $known_caps[$cap_name]              = true;
                        }
                    }
                }
            }
        }

        // 4. Coleta capacidades customizadas criadas pelo administrador no plugin
        $custom_caps = get_option('wpap_custom_capabilities', array());
        if (is_array($custom_caps)) {
            foreach ($custom_caps as $cap_name) {
                if (is_string($cap_name) && $cap_name !== '' && !isset($known_caps[$cap_name])) {
                    $groups['custom_plugins']['caps'][] = $cap_name;
                    $known_caps[$cap_name]              = true;
                }
            }
        }

        // Ordena capacidades em cada grupo
        foreach ($groups as $k => &$g) {
            $g['caps'] = array_values(array_unique($g['caps']));
            sort($g['caps']);
        }
        unset($g);

        return apply_filters('wpap_capabilities_grouped', $groups);
    }

    /**
     * Traduz/descreve as principais capacidades para facilitar o uso do administrador
     */
    public static function get_capability_labels()
    {
        $labels = array(
            'read'                     => 'Acessar o painel / Leitura básica',
            'manage_options'           => 'Gerenciar configurações gerais do site (Admin)',
            'edit_posts'               => 'Criar e editar próprios posts',
            'edit_others_posts'        => 'Editar posts de outros autores',
            'edit_published_posts'     => 'Editar posts já publicados',
            'publish_posts'            => 'Publicar posts diretamente',
            'delete_posts'             => 'Excluir próprios posts',
            'delete_others_posts'      => 'Excluir posts de outros autores',
            'delete_published_posts'   => 'Excluir posts já publicados',
            'edit_pages'               => 'Criar e editar páginas',
            'edit_others_pages'        => 'Editar páginas de outros autores',
            'edit_published_pages'     => 'Editar páginas publicadas',
            'publish_pages'            => 'Publicar páginas',
            'delete_pages'             => 'Excluir páginas',
            'delete_others_pages'      => 'Excluir páginas de outros autores',
            'delete_published_pages'   => 'Excluir páginas publicadas',
            'upload_files'             => 'Fazer upload de arquivos e imagens (Mídia)',
            'manage_categories'        => 'Gerenciar categorias e tags',
            'moderate_comments'        => 'Moderar comentários',
            'list_users'               => 'Visualizar lista de usuários',
            'create_users'             => 'Criar novos usuários',
            'edit_users'               => 'Editar dados de usuários',
            'delete_users'             => 'Excluir usuários',
            'promote_users'            => 'Alterar perfis e permissões de usuários',
            'activate_plugins'         => 'Ativar e desativar plugins',
            'install_plugins'          => 'Instalar novos plugins',
            'update_plugins'           => 'Atualizar plugins',
            'delete_plugins'           => 'Excluir plugins',
            'switch_themes'            => 'Trocar o tema do site',
            'edit_theme_options'       => 'Editar menus, widgets e personalizador do tema',
            'unfiltered_html'          => 'Inserir HTML/iframes/scripts sem filtro',
            'manage_wpap_audit'        => 'Auditoria: Visualizar e exportar logs de auditoria',
            'manage_wpap_permissions'  => 'Auditoria: Gerenciar todas as permissões de usuários e perfis',
        );

        return apply_filters('wpap_capability_labels', $labels);
    }

    /**
     * Retorna todos os perfis (Roles) registrados no WordPress com contagem de usuários
     */
    public static function get_all_roles_data()
    {
        $wp_roles   = wp_roles();
        $user_counts = count_users();
        $avail_roles = $user_counts['avail_roles'] ?? array();
        $builtin     = array('administrator', 'editor', 'author', 'contributor', 'subscriber');

        $result = array();
        foreach ($wp_roles->roles as $role_slug => $role_info) {
            $caps = array();
            if (!empty($role_info['capabilities']) && is_array($role_info['capabilities'])) {
                foreach ($role_info['capabilities'] as $c_key => $c_val) {
                    if ($c_val && strpos($c_key, 'level_') !== 0) {
                        $caps[] = $c_key;
                    }
                }
            }
            $result[$role_slug] = array(
                'slug'       => $role_slug,
                'name'       => translate_user_role($role_info['name']),
                'raw_name'   => $role_info['name'],
                'is_builtin' => in_array($role_slug, $builtin, true),
                'user_count' => isset($avail_roles[$role_slug]) ? (int) $avail_roles[$role_slug] : 0,
                'caps'       => $caps,
                'caps_count' => count($caps),
            );
        }

        return $result;
    }

    /**
     * Salva as capacidades (Capabilities) de um Perfil (Role)
     */
    public static function update_role_capabilities($role_slug, $new_caps = array(), $display_name = '')
    {
        $role_slug = sanitize_key($role_slug);
        $wp_roles  = wp_roles();
        $role_obj  = get_role($role_slug);

        if (!$role_obj) {
            return new WP_Error('invalid_role', 'Perfil não encontrado.');
        }

        $new_caps = array_values(array_unique(array_filter(array_map('sanitize_text_field', (array) $new_caps))));

        // Proteção crítica: o perfil administrator nunca pode perder manage_options ou manage_wpap_permissions
        if ($role_slug === 'administrator') {
            $protected = array('read', 'manage_options', 'edit_users', 'promote_users', 'list_users', 'manage_wpap_audit', 'manage_wpap_permissions');
            $new_caps  = array_values(array_unique(array_merge($new_caps, $protected)));
        }

        $old_caps = array();
        foreach ((array) $role_obj->capabilities as $ck => $cv) {
            if ($cv && strpos($ck, 'level_') !== 0) {
                $old_caps[] = $ck;
            }
        }

        $added   = array_values(array_diff($new_caps, $old_caps));
        $removed = array_values(array_diff($old_caps, $new_caps));

        foreach ($removed as $rem_cap) {
            $role_obj->remove_cap($rem_cap);
        }
        foreach ($added as $add_cap) {
            $role_obj->add_cap($add_cap, true);
        }

        // Atualiza o nome de exibição do perfil se fornecido
        if ($display_name !== '' && isset($wp_roles->roles[$role_slug])) {
            $clean_name = sanitize_text_field($display_name);
            if ($wp_roles->roles[$role_slug]['name'] !== $clean_name) {
                $wp_roles->roles[$role_slug]['name'] = $clean_name;
                $wp_roles->role_names[$role_slug]    = $clean_name;
                update_option($wp_roles->role_key, $wp_roles->roles);
            }
        }

        WPAP_Logger::log(
            'permissions',
            'role_capabilities_updated',
            sprintf(
                'Permissões do perfil "%s" (%s) atualizadas: +%d concedida(s), -%d removida(s).',
                $wp_roles->roles[$role_slug]['name'] ?? $role_slug,
                $role_slug,
                count($added),
                count($removed)
            ),
            array(
                'role'       => $role_slug,
                'adicionadas'=> $added,
                'removidas'  => $removed,
                'total_caps' => count($new_caps),
            ),
            'role',
            $role_slug,
            $wp_roles->roles[$role_slug]['name'] ?? $role_slug,
            'warning'
        );

        return array(
            'added'   => $added,
            'removed' => $removed,
            'total'   => count($new_caps),
        );
    }

    /**
     * Cria um novo Perfil (Role), opcionalmente clonando de outro perfil
     */
    public static function create_custom_role($role_slug, $display_name, $clone_from = '')
    {
        $role_slug    = sanitize_key($role_slug);
        $display_name = sanitize_text_field($display_name);

        if ($role_slug === '' || $display_name === '') {
            return new WP_Error('missing_data', 'Identificador (slug) e Nome do Perfil são obrigatórios.');
        }

        if (get_role($role_slug)) {
            return new WP_Error('role_exists', 'Já existe um perfil com este identificador.');
        }

        $caps = array('read' => true);
        if ($clone_from !== '') {
            $source = get_role(sanitize_key($clone_from));
            if ($source && is_array($source->capabilities)) {
                $caps = $source->capabilities;
            }
        }

        $created = add_role($role_slug, $display_name, $caps);
        if (!$created) {
            return new WP_Error('create_failed', 'Não foi possível criar o perfil.');
        }

        WPAP_Logger::log(
            'permissions',
            'role_created',
            sprintf('Novo perfil de usuário criado: "%s" (%s)%s.', $display_name, $role_slug, $clone_from ? ' [clonado de ' . $clone_from . ']' : ''),
            array('role_slug' => $role_slug, 'display_name' => $display_name, 'cloned_from' => $clone_from),
            'role',
            $role_slug,
            $display_name,
            'warning'
        );

        return true;
    }

    /**
     * Exclui um perfil customizado
     */
    public static function delete_custom_role($role_slug)
    {
        $role_slug = sanitize_key($role_slug);
        $builtin   = array('administrator', 'editor', 'author', 'contributor', 'subscriber');

        if (in_array($role_slug, $builtin, true)) {
            return new WP_Error('protected_role', 'Perfis nativos padrão do WordPress não podem ser excluídos.');
        }

        $role = get_role($role_slug);
        if (!$role) {
            return new WP_Error('not_found', 'Perfil não encontrado.');
        }

        remove_role($role_slug);

        WPAP_Logger::log(
            'permissions',
            'role_deleted',
            sprintf('Perfil de usuário "%s" foi excluído do sistema.', $role_slug),
            array('role_slug' => $role_slug),
            'role',
            $role_slug,
            $role_slug,
            'critical'
        );

        return true;
    }

    /**
     * Registra uma nova capacidade (Capability) customizada
     */
    public static function register_custom_capability($cap_name, $assign_to_admin = true)
    {
        $cap_name = sanitize_key($cap_name);
        if ($cap_name === '') {
            return new WP_Error('invalid_cap', 'Nome da capacidade inválido.');
        }

        $custom_caps = get_option('wpap_custom_capabilities', array());
        if (!is_array($custom_caps)) {
            $custom_caps = array();
        }
        if (!in_array($cap_name, $custom_caps, true)) {
            $custom_caps[] = $cap_name;
            update_option('wpap_custom_capabilities', $custom_caps);
        }

        if ($assign_to_admin) {
            $admin = get_role('administrator');
            if ($admin) {
                $admin->add_cap($cap_name, true);
            }
        }

        WPAP_Logger::log(
            'permissions',
            'custom_capability_created',
            sprintf('Nova capacidade customizada registrada: "%s".', $cap_name),
            array('capability' => $cap_name, 'assigned_to_admin' => (bool) $assign_to_admin),
            'capability',
            0,
            $cap_name,
            'info'
        );

        return $cap_name;
    }

    // =========================================================================
    // GERENCIAMENTO DE PERMISSÕES INDIVIDUAIS POR USUÁRIO
    // =========================================================================

    /**
     * Retorna os detalhes completos de permissões de um usuário específico
     */
    public static function get_user_permissions_detail($user_id)
    {
        $user = get_userdata(intval($user_id));
        if (!$user) {
            return new WP_Error('user_not_found', 'Usuário não encontrado.');
        }

        $wp_roles    = wp_roles();
        $user_roles  = (array) $user->roles;
        $role_caps   = array();

        foreach ($user_roles as $r_slug) {
            $r_obj = get_role($r_slug);
            if ($r_obj && is_array($r_obj->capabilities)) {
                foreach ($r_obj->capabilities as $ck => $cv) {
                    if ($cv && strpos($ck, 'level_') !== 0) {
                        $role_caps[$ck] = true;
                    }
                }
            }
        }

        // Capacidades diretas atribuídas ou negadas especificamente ao usuário ($user->caps)
        $direct_granted = array();
        $direct_denied  = array();
        if (is_array($user->caps)) {
            foreach ($user->caps as $ck => $cv) {
                if (isset($wp_roles->roles[$ck]) || strpos($ck, 'level_') === 0) {
                    continue;
                }
                if ($cv === true) {
                    $direct_granted[] = $ck;
                } elseif ($cv === false) {
                    $direct_denied[] = $ck;
                }
            }
        }

        $is_locked   = (bool) get_user_meta($user->ID, '_wpap_user_locked', true);
        $lock_reason = (string) get_user_meta($user->ID, '_wpap_user_lock_reason', true);

        return array(
            'id'             => $user->ID,
            'user_login'     => $user->user_login,
            'user_email'     => $user->user_email,
            'display_name'   => $user->display_name,
            'roles'          => array_values($user_roles),
            'role_caps'      => array_keys($role_caps),
            'direct_granted' => $direct_granted,
            'direct_denied'  => $direct_denied,
            'is_locked'      => $is_locked,
            'lock_reason'    => $lock_reason,
        );
    }

    /**
     * Salva múltiplos perfis (Roles), capacidades individuais (Permitidas / Negadas) e status de bloqueio de um usuário
     */
    public static function save_user_permissions($user_id, $roles = array(), $granted_caps = array(), $denied_caps = array(), $is_locked = false, $lock_reason = '')
    {
        $user_id = intval($user_id);
        $user    = get_userdata($user_id);
        if (!$user) {
            return new WP_Error('user_not_found', 'Usuário não encontrado.');
        }

        $current_user_id = get_current_user_id();
        $roles           = array_values(array_unique(array_filter(array_map('sanitize_key', (array) $roles))));
        $granted_caps    = array_values(array_unique(array_filter(array_map('sanitize_text_field', (array) $granted_caps))));
        $denied_caps     = array_values(array_unique(array_filter(array_map('sanitize_text_field', (array) $denied_caps))));

        // Proteção contra auto-bloqueio do próprio administrador logado
        if ($user_id === $current_user_id) {
            if ($is_locked) {
                return new WP_Error('self_lock', 'Você não pode suspender a sua própria conta de administrador.');
            }
            if (!in_array('administrator', $roles, true) && in_array('administrator', (array) $user->roles, true)) {
                $roles[] = 'administrator';
            }
            $denied_caps = array_diff($denied_caps, array('manage_options', 'manage_wpap_permissions', 'manage_wpap_audit', 'edit_users'));
        }

        $old_roles = (array) $user->roles;

        // 1. Atualiza os perfis (suporta múltiplos perfis simultâneos)
        foreach ($old_roles as $old_r) {
            if (!in_array($old_r, $roles, true)) {
                $user->remove_role($old_r);
            }
        }
        $valid_roles = array();
        foreach ($roles as $new_r) {
            if (get_role($new_r)) {
                $valid_roles[] = $new_r;
                if (!in_array($new_r, (array) $user->roles, true)) {
                    $user->add_role($new_r);
                }
            }
        }
        $roles = $valid_roles;

        // 2. Limpa overrides individuais antigos (preservando os roles no array caps)
        $wp_roles = wp_roles();
        if (is_array($user->caps)) {
            foreach (array_keys($user->caps) as $ck) {
                if (!isset($wp_roles->roles[$ck]) && strpos($ck, 'level_') !== 0) {
                    $user->remove_cap($ck);
                }
            }
        }

        // 3. Aplica capacidades concedidas e negadas diretamente ao usuário
        foreach ($granted_caps as $g_cap) {
            $user->add_cap($g_cap, true);
        }
        foreach ($denied_caps as $d_cap) {
            $user->add_cap($d_cap, false);
        }

        // 4. Status de suspensão/bloqueio da conta
        $was_locked = (bool) get_user_meta($user_id, '_wpap_user_locked', true);
        if ($is_locked) {
            update_user_meta($user_id, '_wpap_user_locked', 1);
            update_user_meta($user_id, '_wpap_user_lock_reason', sanitize_text_field($lock_reason));
            // Encerra todas as sessões ativas do usuário bloqueado
            if (class_exists('WP_Session_Tokens')) {
                $sessions = WP_Session_Tokens::get_instance($user_id);
                $sessions->destroy_all();
            }
        } else {
            delete_user_meta($user_id, '_wpap_user_locked');
            delete_user_meta($user_id, '_wpap_user_lock_reason');
        }

        clean_user_cache($user_id);

        WPAP_Logger::log(
            'permissions',
            'user_permissions_updated',
            sprintf(
                'Permissões individuais do usuário "%s" atualizadas (Perfis: [%s] | Extras: +%d / Bloqueadas: -%d | Conta: %s).',
                $user->user_login,
                implode(', ', $roles),
                count($granted_caps),
                count($denied_caps),
                $is_locked ? 'SUSPENSA' : 'Ativa'
            ),
            array(
                'user_id'      => $user_id,
                'user_login'   => $user->user_login,
                'old_roles'    => $old_roles,
                'new_roles'    => $roles,
                'granted_caps' => $granted_caps,
                'denied_caps'  => $denied_caps,
                'was_locked'   => $was_locked,
                'is_locked'    => (bool) $is_locked,
                'lock_reason'  => $lock_reason,
            ),
            'user',
            $user_id,
            $user->user_login,
            $is_locked ? 'critical' : 'warning'
        );

        return true;
    }

    // =========================================================================
    // CONTROLE DE ACESSO A MENUS DO PAINEL (WP-ADMIN) POR PERFIL
    // =========================================================================

    /**
     * Captura a lista de menus do wp-admin e remove os menus restritos para o perfil do usuário atual
     */
    public static function capture_and_restrict_admin_menus()
    {
        global $menu;
        if (!is_array($menu)) {
            return;
        }

        // Apenas administradores devem atualizar o catálogo global de menus
        if (current_user_can('manage_options')) {
            $catalog = array();
            foreach ($menu as $item) {
                if (empty($item[2]) || empty($item[0])) {
                    continue;
                }
                $title = trim(wp_strip_all_tags(preg_replace('/<span.*?>.*?<\/span>/is', '', (string) $item[0])));
                if ($title === '') {
                    continue;
                }
                $catalog[$item[2]] = array(
                    'slug'  => $item[2],
                    'title' => $title,
                    'cap'   => $item[1] ?? 'read',
                );
            }
            if (!empty($catalog) && $catalog !== get_option('wpap_admin_menus_catalog', array())) {
                update_option('wpap_admin_menus_catalog', $catalog, false);
            }
        }

        // Administradores com manage_wpap_permissions nunca têm menus bloqueados
        if (current_user_can('manage_options') || current_user_can('manage_wpap_permissions')) {
            return;
        }

        $restricted = self::get_restricted_menus_for_current_user();
        if (empty($restricted)) {
            return;
        }

        foreach ($restricted as $menu_slug) {
            remove_menu_page($menu_slug);
        }
    }

    /**
     * Bloqueia o acesso direto via URL aos menus restritos para o perfil do usuário
     */
    public static function enforce_restricted_menu_access()
    {
        if (defined('DOING_AJAX') && DOING_AJAX) {
            return;
        }
        if (current_user_can('manage_options') || current_user_can('manage_wpap_permissions')) {
            return;
        }

        $restricted = self::get_restricted_menus_for_current_user();
        if (empty($restricted)) {
            return;
        }

        global $pagenow;
        $current_page = isset($_GET['page']) ? sanitize_text_field(wp_unslash($_GET['page'])) : '';
        $post_type    = isset($_GET['post_type']) ? sanitize_key($_GET['post_type']) : '';
        $taxonomy     = isset($_GET['taxonomy']) ? sanitize_key($_GET['taxonomy']) : '';

        $targets = array();
        if ($current_page !== '') {
            $targets[] = $current_page;
            $targets[] = $pagenow . '?page=' . $current_page;
        } elseif ($pagenow === 'edit.php' && $post_type !== '' && $post_type !== 'post') {
            $targets[] = 'edit.php?post_type=' . $post_type;
        } elseif ($pagenow === 'post-new.php' && $post_type !== '' && $post_type !== 'post') {
            $targets[] = 'edit.php?post_type=' . $post_type;
        } elseif ($pagenow === 'post-new.php') {
            $targets[] = 'edit.php';
        } elseif ($pagenow === 'edit-tags.php' && $taxonomy !== '') {
            $tax_target = 'edit-tags.php?taxonomy=' . $taxonomy;
            if ($post_type !== '') {
                $targets[] = $tax_target . '&post_type=' . $post_type;
            }
            $targets[] = $tax_target;
        } else {
            $targets[] = $pagenow;
        }

        $matched_target = '';
        foreach ($targets as $candidate) {
            if (in_array($candidate, $restricted, true)) {
                $matched_target = $candidate;
                break;
            }
        }

        if ($matched_target !== '') {
            WPAP_Logger::log(
                'permissions',
                'restricted_menu_blocked',
                sprintf('Acesso bloqueado ao menu restrito "%s".', $matched_target),
                array('target' => $matched_target, 'pagenow' => $pagenow),
                'menu',
                0,
                $matched_target,
                'warning'
            );
            wp_die(
                '<h1>Acesso Restrito</h1><p>Seu perfil de usuário não possui permissão para acessar este módulo administrativo.</p>',
                'Acesso Restrito',
                array('response' => 403, 'back_link' => true)
            );
        }
    }

    /**
     * Retorna os slugs de menus bloqueados para o usuário logado
     */
    public static function get_restricted_menus_for_current_user()
    {
        $user = wp_get_current_user();
        if (!$user || empty($user->roles)) {
            return array();
        }

        $all_restrictions = get_option('wpap_role_menu_restrictions', array());
        if (!is_array($all_restrictions) || empty($all_restrictions)) {
            return array();
        }

        // Um menu só é bloqueado se estiver restrito em TODOS os perfis do usuário
        $user_roles = (array) $user->roles;
        $blocked    = null;

        foreach ($user_roles as $r_slug) {
            $role_blocked = isset($all_restrictions[$r_slug]) && is_array($all_restrictions[$r_slug])
                ? $all_restrictions[$r_slug]
                : array();
            if ($blocked === null) {
                $blocked = $role_blocked;
            } else {
                $blocked = array_intersect($blocked, $role_blocked);
            }
        }

        return is_array($blocked) ? array_values($blocked) : array();
    }
}
