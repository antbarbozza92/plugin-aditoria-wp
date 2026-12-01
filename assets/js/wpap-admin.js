/**
 * Controlador JavaScript do Painel Administrativo
 * WP Auditoria & Gerenciador Universal de Permissões
 */

(function ($) {
    'use strict';

    $(document).ready(function () {
        var ajaxUrl = (typeof WPAPAdmin !== 'undefined' && WPAPAdmin.ajaxUrl) ? WPAPAdmin.ajaxUrl : '/wp-admin/admin-ajax.php';
        var nonce = (typeof WPAPAdmin !== 'undefined' && WPAPAdmin.nonce) ? WPAPAdmin.nonce : '';
        var rolesData = (typeof WPAPAdmin !== 'undefined' && WPAPAdmin.rolesData) ? WPAPAdmin.rolesData : {};
        var menuRestrictions = (typeof WPAPAdmin !== 'undefined' && WPAPAdmin.menuRestrictions) ? WPAPAdmin.menuRestrictions : {};
        var currentRoleSlug = '';

        function escapeHtml(value) {
            if (value === null || value === undefined) {
                return '';
            }
            return String(value)
                .replace(/&/g, '&amp;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }

        // =====================================================================
        // 1. MODAL DE DETALHES DO LOG DE AUDITORIA
        // =====================================================================
        $(document).on('click', '.wpap-btn-view-log', function (e) {
            e.preventDefault();
            var raw = $(this).attr('data-log');
            if (!raw) return;

            var log = {};
            try {
                log = JSON.parse(raw);
            } catch (err) {
                return;
            }

            var html = '<div class="wpap-detail-grid">' +
                '<div class="wpap-detail-item"><strong>ID do Evento</strong>#' + escapeHtml(log.id) + '</div>' +
                '<div class="wpap-detail-item"><strong>Data / Hora</strong>' + escapeHtml(log.created_at || '-') + '</div>' +
                '<div class="wpap-detail-item"><strong>Usuário</strong>' + escapeHtml(log.user_login || 'visitante') + (log.user_id ? ' (ID #' + escapeHtml(log.user_id) + ')' : '') + '</div>' +
                '<div class="wpap-detail-item"><strong>Perfis (Roles)</strong>' + escapeHtml(log.user_roles || '-') + '</div>' +
                '<div class="wpap-detail-item"><strong>Endereço IP</strong><code>' + escapeHtml(log.ip_address || '-') + '</code></div>' +
                '<div class="wpap-detail-item"><strong>Categoria / Ação</strong>' + escapeHtml(log.category || '') + ' (<code>' + escapeHtml(log.action || '') + '</code>)</div>' +
                '<div class="wpap-detail-item"><strong>Objeto Alvo</strong>' + escapeHtml(log.object_type || '-') + ' #' + escapeHtml(log.object_id || '0') + ' (' + escapeHtml(log.object_name || '-') + ')</div>' +
                '<div class="wpap-detail-item"><strong>Severidade</strong>' + escapeHtml(log.severity || 'Info') + '</div>' +
                '</div>';

            html += '<div class="wpap-detail-item" style="margin-bottom:12px;"><strong>Descrição Completa</strong>' + escapeHtml(log.description || '') + '</div>';
            html += '<div class="wpap-detail-item" style="margin-bottom:12px;"><strong>URI da Requisição</strong><code>' + escapeHtml(log.request_uri || '-') + '</code></div>';
            html += '<div class="wpap-detail-item" style="margin-bottom:12px;"><strong>Navegador / User-Agent</strong><span style="font-size:12px;">' + escapeHtml(log.user_agent || '-') + '</span></div>';

            if (log.metadata && Object.keys(log.metadata).length > 0) {
                html += '<div><strong style="display:block;margin-bottom:6px;font-size:12px;text-transform:uppercase;color:#475569;">Metadados e Alterações (Antes / Depois)</strong>' +
                    '<pre class="wpap-json-pre">' + escapeHtml(JSON.stringify(log.metadata, null, 2)) + '</pre></div>';
            }

            $('#wpap-log-modal-content').html(html);
            $('#wpap-log-modal').fadeIn(150);
        });

        $(document).on('click', '.wpap-modal-close, .wpap-modal-backdrop', function () {
            $('#wpap-log-modal').fadeOut(150);
        });

        $(document).on('keydown', function (e) {
            if (e.key === 'Escape' && $('#wpap-log-modal').is(':visible')) {
                $('#wpap-log-modal').fadeOut(150);
            }
        });

        // =====================================================================
        // 2. GERENCIADOR DE PERFIS E CAPACIDADES (ROLES & CAPABILITIES)
        // =====================================================================
        function loadRoleIntoMatrix(roleSlug) {
            if (!rolesData[roleSlug]) return;
            currentRoleSlug = roleSlug;
            var r = rolesData[roleSlug];

            $('#wpap-role-selector .wpap-role-item').removeClass('is-active');
            $('#wpap-role-selector .wpap-role-item[data-role="' + roleSlug + '"]').addClass('is-active');

            $('#wpap-edit-role-name').val(r.name);
            $('#wpap-current-role-slug').text(roleSlug);

            if (r.is_builtin) {
                $('#wpap-btn-delete-role').hide();
            } else {
                $('#wpap-btn-delete-role').show();
            }

            var capsSet = {};
            if (Array.isArray(r.caps)) {
                r.caps.forEach(function (c) { capsSet[c] = true; });
            }

            $('.wpap-role-cap-cb').each(function () {
                var val = $(this).val();
                var checked = !!capsSet[val];
                $(this).prop('checked', checked);
                $(this).closest('.wpap-cap-checkbox-card').toggleClass('is-checked', checked);
            });
        }

        if ($('#wpap-role-selector').length > 0) {
            var firstRole = $('#wpap-role-selector .wpap-role-item').first().attr('data-role');
            if (firstRole) {
                loadRoleIntoMatrix(firstRole);
            }
        }

        $(document).on('click', '#wpap-role-selector .wpap-role-item', function () {
            var roleSlug = $(this).attr('data-role');
            loadRoleIntoMatrix(roleSlug);
        });

        $(document).on('change', '.wpap-role-cap-cb', function () {
            $(this).closest('.wpap-cap-checkbox-card').toggleClass('is-checked', $(this).is(':checked'));
        });

        // Filtro rápido de capacidades
        $('#wpap-filter-caps').on('input', function () {
            var q = $.trim($(this).val().toLowerCase());
            $('#wpap-role-caps-matrix .wpap-cap-checkbox-card').each(function () {
                var text = $(this).attr('data-cap-search') || '';
                $(this).toggle(q === '' || text.indexOf(q) !== -1);
            });
        });

        $('#wpap-btn-check-all-caps').on('click', function () {
            $('#wpap-role-caps-matrix .wpap-cap-checkbox-card:visible .wpap-role-cap-cb').prop('checked', true).trigger('change');
        });

        $('#wpap-btn-uncheck-all-caps').on('click', function () {
            $('#wpap-role-caps-matrix .wpap-cap-checkbox-card:visible .wpap-role-cap-cb').prop('checked', false).trigger('change');
        });

        // Salvar capacidades do Perfil
        $('#wpap-btn-save-role').on('click', function () {
            if (!currentRoleSlug) return;
            var $btn = $(this);
            var selectedCaps = [];
            $('.wpap-role-cap-cb:checked').each(function () {
                selectedCaps.push($(this).val());
            });

            var displayName = $.trim($('#wpap-edit-role-name').val());
            var origText = $btn.html();
            $btn.prop('disabled', true).text('Salvando...');

            $.post(ajaxUrl, {
                action: 'wpap_save_role_caps',
                nonce: nonce,
                role: currentRoleSlug,
                display_name: displayName,
                caps: selectedCaps
            }, function (res) {
                $btn.prop('disabled', false).html(origText);
                if (res && res.success) {
                    if (res.data.rolesData) {
                        rolesData = res.data.rolesData;
                    }
                    if (rolesData[currentRoleSlug]) {
                        $('#wpap-role-count-' + currentRoleSlug).text(rolesData[currentRoleSlug].caps_count + ' perm.');
                        $('#wpap-role-selector .wpap-role-item[data-role="' + currentRoleSlug + '"] .wpap-role-item-main strong').text(rolesData[currentRoleSlug].name);
                        loadRoleIntoMatrix(currentRoleSlug);
                    }
                    alert(res.data.message || 'Permissões salvas com sucesso!');
                } else {
                    alert((res && res.data && res.data.message) ? res.data.message : 'Erro ao salvar permissões.');
                }
            }, 'json').fail(function () {
                $btn.prop('disabled', false).html(origText);
                alert('Falha de comunicação ao salvar permissões.');
            });
        });

        // Criar novo Perfil
        $('#wpap-btn-create-role').on('click', function () {
            var slug = $.trim($('#wpap-new-role-slug').val());
            var name = $.trim($('#wpap-new-role-name').val());
            var cloneFrom = $('#wpap-new-role-clone').val();

            if (!slug || !name) {
                alert('Informe o Identificador (Slug) e o Nome de Exibição do novo perfil.');
                return;
            }

            var $btn = $(this);
            $btn.prop('disabled', true).text('Criando...');

            $.post(ajaxUrl, {
                action: 'wpap_create_role',
                nonce: nonce,
                slug: slug,
                name: name,
                clone_from: cloneFrom
            }, function (res) {
                if (res && res.success) {
                    alert(res.data.message);
                    window.location.reload();
                } else {
                    $btn.prop('disabled', false).text('Criar Perfil de Usuário');
                    alert((res && res.data && res.data.message) ? res.data.message : 'Erro ao criar perfil.');
                }
            }, 'json').fail(function () {
                $btn.prop('disabled', false).text('Criar Perfil de Usuário');
                alert('Falha de comunicação ao criar perfil.');
            });
        });

        // Excluir Perfil Customizado
        $('#wpap-btn-delete-role').on('click', function () {
            if (!currentRoleSlug) return;
            if (!confirm('Tem certeza que deseja excluir o perfil "' + currentRoleSlug + '"?')) {
                return;
            }

            $.post(ajaxUrl, {
                action: 'wpap_delete_role',
                nonce: nonce,
                role: currentRoleSlug
            }, function (res) {
                if (res && res.success) {
                    alert(res.data.message);
                    window.location.reload();
                } else {
                    alert((res && res.data && res.data.message) ? res.data.message : 'Erro ao excluir perfil.');
                }
            }, 'json').fail(function () {
                alert('Falha de comunicação ao excluir perfil.');
            });
        });

        // Registrar nova Capacidade
        $('#wpap-btn-create-cap').on('click', function () {
            var cap = $.trim($('#wpap-new-cap-slug').val());
            if (!cap) {
                alert('Informe o identificador da nova capacidade.');
                return;
            }

            var $btn = $(this);
            $btn.prop('disabled', true).text('Registrando...');

            $.post(ajaxUrl, {
                action: 'wpap_create_capability',
                nonce: nonce,
                capability: cap
            }, function (res) {
                if (res && res.success) {
                    alert(res.data.message);
                    window.location.reload();
                } else {
                    $btn.prop('disabled', false).text('Adicionar Capacidade ao Site');
                    alert((res && res.data && res.data.message) ? res.data.message : 'Erro ao registrar capacidade.');
                }
            }, 'json').fail(function () {
                $btn.prop('disabled', false).text('Adicionar Capacidade ao Site');
                alert('Falha de comunicação ao registrar capacidade.');
            });
        });

        // =====================================================================
        // 3. GERENCIADOR DE PERMISSÕES INDIVIDUAIS POR USUÁRIO
        // =====================================================================
        function updateInheritedHintsForUser() {
            var selectedRoles = [];
            $('.wpap-user-role-cb:checked').each(function () {
                selectedRoles.push($(this).val());
            });

            var inheritedMap = {};
            selectedRoles.forEach(function (rSlug) {
                if (rolesData[rSlug] && Array.isArray(rolesData[rSlug].caps)) {
                    rolesData[rSlug].caps.forEach(function (c) {
                        inheritedMap[c] = true;
                    });
                }
            });

            $('.wpap-user-cap-row').each(function () {
                var cap = $(this).attr('data-cap');
                var $hint = $(this).find('.wpap-inherited-hint');
                if (inheritedMap[cap]) {
                    $hint.text('✔ Concedida pelo perfil').removeClass('no-role-cap').addClass('has-role-cap');
                } else {
                    $hint.text('✖ Não incluída no perfil').removeClass('has-role-cap').addClass('no-role-cap');
                }
            });
        }

        $(document).on('change', '.wpap-user-role-cb', function () {
            updateInheritedHintsForUser();
        });

        $(document).on('change', '.wpap-user-cap-select', function () {
            var val = $(this).val();
            var $row = $(this).closest('.wpap-user-cap-row');
            $row.removeClass('is-granted is-denied');
            if (val === 'grant') {
                $row.addClass('is-granted');
            } else if (val === 'deny') {
                $row.addClass('is-denied');
            }
        });

        $('#wpap-filter-user-caps').on('input', function () {
            var q = $.trim($(this).val().toLowerCase());
            $('#wpap-user-caps-matrix .wpap-user-cap-row').each(function () {
                var text = $(this).attr('data-cap-search') || '';
                $(this).toggle(q === '' || text.indexOf(q) !== -1);
            });
        });

        $(document).on('click', '.wpap-btn-manage-user', function (e) {
            e.preventDefault();
            var userId = $(this).attr('data-user-id');
            var $btn = $(this);
            var orig = $btn.html();
            $btn.prop('disabled', true).text('Carregando...');

            $.post(ajaxUrl, {
                action: 'wpap_get_user_permissions',
                nonce: nonce,
                user_id: userId
            }, function (res) {
                $btn.prop('disabled', false).html(orig);
                if (!res || !res.success) {
                    alert((res && res.data && res.data.message) ? res.data.message : 'Erro ao carregar usuário.');
                    return;
                }

                var d = res.data;
                $('#wpap-editing-user-id').val(d.id);
                $('#wpap-user-editor-title').text('👤 Permissões Individuais: ' + (d.display_name || d.user_login) + ' (@' + d.user_login + ')');
                $('#wpap-user-editor-subtitle').text('E-mail: ' + d.user_email + ' | ID #' + d.id);

                // Marca os roles do usuário
                $('.wpap-user-role-cb').prop('checked', false);
                if (Array.isArray(d.roles)) {
                    d.roles.forEach(function (rSlug) {
                        $('.wpap-user-role-cb[value="' + rSlug + '"]').prop('checked', true);
                    });
                }

                // Status de bloqueio
                $('#wpap-user-locked-cb').prop('checked', !!d.is_locked);
                $('#wpap-user-lock-reason').val(d.lock_reason || '');

                // Capacidades diretas (grant / deny / inherit)
                var grantedSet = {};
                var deniedSet = {};
                if (Array.isArray(d.direct_granted)) {
                    d.direct_granted.forEach(function (c) { grantedSet[c] = true; });
                }
                if (Array.isArray(d.direct_denied)) {
                    d.direct_denied.forEach(function (c) { deniedSet[c] = true; });
                }

                $('.wpap-user-cap-select').each(function () {
                    var cap = $(this).attr('data-cap');
                    if (grantedSet[cap]) {
                        $(this).val('grant').trigger('change');
                    } else if (deniedSet[cap]) {
                        $(this).val('deny').trigger('change');
                    } else {
                        $(this).val('inherit').trigger('change');
                    }
                });

                updateInheritedHintsForUser();

                $('#wpap-user-editor-card').slideDown(200);
                $('html, body').animate({
                    scrollTop: $('#wpap-user-editor-card').offset().top - 40
                }, 350);
            }, 'json').fail(function () {
                $btn.prop('disabled', false).html(orig);
                alert('Falha de comunicação ao carregar permissões do usuário.');
            });
        });

        $('#wpap-btn-close-user-editor').on('click', function () {
            $('#wpap-user-editor-card').slideUp(200);
        });

        $('#wpap-btn-save-user-perms').on('click', function () {
            var userId = $('#wpap-editing-user-id').val();
            if (!userId || userId === '0') return;

            var roles = [];
            $('.wpap-user-role-cb:checked').each(function () {
                roles.push($(this).val());
            });

            var grantedCaps = [];
            var deniedCaps = [];
            $('.wpap-user-cap-select').each(function () {
                var val = $(this).val();
                var cap = $(this).attr('data-cap');
                if (val === 'grant') {
                    grantedCaps.push(cap);
                } else if (val === 'deny') {
                    deniedCaps.push(cap);
                }
            });

            var isLocked = $('#wpap-user-locked-cb').is(':checked') ? 1 : 0;
            var lockReason = $.trim($('#wpap-user-lock-reason').val());

            var $btn = $(this);
            var orig = $btn.html();
            $btn.prop('disabled', true).text('Salvando...');

            $.post(ajaxUrl, {
                action: 'wpap_save_user_permissions',
                nonce: nonce,
                user_id: userId,
                roles: roles,
                granted_caps: grantedCaps,
                denied_caps: deniedCaps,
                is_locked: isLocked,
                lock_reason: lockReason
            }, function (res) {
                $btn.prop('disabled', false).html(orig);
                if (res && res.success) {
                    alert(res.data.message);
                    window.location.reload();
                } else {
                    alert((res && res.data && res.data.message) ? res.data.message : 'Erro ao salvar permissões do usuário.');
                }
            }, 'json').fail(function () {
                $btn.prop('disabled', false).html(orig);
                alert('Falha de comunicação ao salvar permissões do usuário.');
            });
        });

        // =====================================================================
        // 4. RESTRIÇÃO DE MENUS DO PAINEL (WP-ADMIN)
        // =====================================================================
        function loadMenuRestrictionsForRole(roleSlug) {
            var blocked = (menuRestrictions && Array.isArray(menuRestrictions[roleSlug])) ? menuRestrictions[roleSlug] : [];
            var blockedSet = {};
            blocked.forEach(function (m) { blockedSet[m] = true; });

            $('.wpap-menu-restrict-cb').each(function () {
                var checked = !!blockedSet[$(this).val()];
                $(this).prop('checked', checked);
                $(this).closest('.wpap-cap-checkbox-card').toggleClass('is-checked', checked);
            });
        }

        if ($('#wpap-menu-role-select').length > 0) {
            loadMenuRestrictionsForRole($('#wpap-menu-role-select').val());
        }

        $('#wpap-menu-role-select').on('change', function () {
            loadMenuRestrictionsForRole($(this).val());
        });

        $(document).on('change', '.wpap-menu-restrict-cb', function () {
            $(this).closest('.wpap-cap-checkbox-card').toggleClass('is-checked', $(this).is(':checked'));
        });

        $('#wpap-btn-save-menus').on('click', function () {
            var role = $('#wpap-menu-role-select').val();
            var menus = [];
            $('.wpap-menu-restrict-cb:checked').each(function () {
                menus.push($(this).val());
            });

            var $btn = $(this);
            var orig = $btn.html();
            $btn.prop('disabled', true).text('Salvando...');

            $.post(ajaxUrl, {
                action: 'wpap_save_menu_restrictions',
                nonce: nonce,
                role: role,
                menus: menus
            }, function (res) {
                $btn.prop('disabled', false).html(orig);
                if (res && res.success) {
                    if (res.data.menuRestrictions) {
                        menuRestrictions = res.data.menuRestrictions;
                    }
                    alert(res.data.message);
                } else {
                    alert((res && res.data && res.data.message) ? res.data.message : 'Erro ao salvar restrições.');
                }
            }, 'json').fail(function () {
                $btn.prop('disabled', false).html(orig);
                alert('Falha de comunicação ao salvar restrições de menu.');
            });
        });

        // =====================================================================
        // 5. CONFIGURAÇÕES E LIMPEZA DE LOGS
        // =====================================================================
        $('#wpap-btn-save-settings').on('click', function () {
            var $btn = $(this);
            var orig = $btn.html();
            $btn.prop('disabled', true).text('Salvando...');

            $.post(ajaxUrl, {
                action: 'wpap_save_settings',
                nonce: nonce,
                enabled: $('#wpap-set-enabled').is(':checked') ? 1 : 0,
                log_failed_auth: $('#wpap-set-failed-auth').is(':checked') ? 1 : 0,
                log_options: $('#wpap-set-options').is(':checked') ? 1 : 0,
                log_custom_ajax: $('#wpap-set-custom-ajax').is(':checked') ? 1 : 0,
                retention_days: $('#wpap-set-retention').val()
            }, function (res) {
                $btn.prop('disabled', false).html(orig);
                if (res && res.success) {
                    alert(res.data.message);
                    window.location.reload();
                } else {
                    alert('Erro ao salvar configurações.');
                }
            }, 'json').fail(function () {
                $btn.prop('disabled', false).html(orig);
                alert('Falha de comunicação ao salvar configurações.');
            });
        });

        $('.wpap-btn-purge').on('click', function () {
            var days = parseInt($(this).attr('data-days'), 10);
            var msg = days > 0
                ? 'Deseja realmente excluir os logs com mais de ' + days + ' dias?'
                : 'ATENÇÃO: Deseja realmente esvaziar TODOS os logs de auditoria?';
            if (!confirm(msg)) return;

            var $btn = $(this);
            var orig = $btn.html();
            $btn.prop('disabled', true).text('Limpando...');

            $.post(ajaxUrl, {
                action: 'wpap_purge_logs',
                nonce: nonce,
                days: days
            }, function (res) {
                $btn.prop('disabled', false).html(orig);
                if (res && res.success) {
                    alert(res.data.message);
                    window.location.reload();
                } else {
                    alert('Erro ao limpar logs.');
                }
            }, 'json').fail(function () {
                $btn.prop('disabled', false).html(orig);
                alert('Falha de comunicação ao limpar logs.');
            });
        });
    });

})(jQuery);
