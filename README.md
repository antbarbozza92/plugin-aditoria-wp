# WP Auditoria & Gerenciador de Permissões

Plugin completo, portátil e independente para **Auditoria de Eventos (Trilha de Auditoria e Segurança)** e **Gerenciamento Avançado de Permissões, Perfis (Roles), Capacidades (Capabilities), Bloqueio de Usuários e Restrição de Menus** em qualquer site WordPress.

---

## Requisitos

- **WordPress:** 5.4 ou superior
- **PHP:** 7.4 ou superior

---

## Principais Recursos

### 1. Auditoria Completa em Tempo Real (`{prefix}auditoria_logs`)
Registra automaticamente quem executou cada ação, quando ocorreu, endereço IP (com suporte a proxy reverso/Cloudflare), navegador (`User-Agent`), URI e o histórico de alterações (antes e depois):

- **Autenticação & Segurança (`auth`)**: logins bem-sucedidos, tentativas de login falhas, logouts, solicitações e redefinições de senha e tentativas de acesso de contas suspensas.
- **Usuários & Permissões (`users` / `permissions`)**: criação e exclusão de usuários, alteração de e-mail, nome ou senha, mudança de perfil (Role), criação/exclusão de perfis, alteração de capacidades e suspensão de contas.
- **Conteúdo Universal (`content`)**: criação, publicação, edição (com diff de título, slug, autor e tamanho do conteúdo), envio para a lixeira, restauração e exclusão permanente de **Posts, Páginas e qualquer Custom Post Type (CPT)**.
- **Biblioteca de Mídia (`media`)**: upload, edição e exclusão de arquivos e anexos.
- **Taxonomias & Menus (`taxonomy` / `system`)**: criação, edição e exclusão de categorias/termos e alterações em menus de navegação.
- **Sistema, Plugins & Temas (`system`)**: ativação/desativação de plugins, troca de tema e alterações em configurações críticas do WordPress.
- **Módulos Customizados (`custom`)**: API pública `WPAP_Logger::log()` e hooks nativos para integração com qualquer tema ou plugin de terceiros.
- **Exportação CSV Segura**: exportação completa ou filtrada dos logs em CSV (UTF-8 com BOM compatível com Microsoft Excel e proteção contra CSV Formula Injection).
- **Retenção Automática (WP-Cron)**: rotina diária que remove automaticamente registros mais antigos que o período configurado.

### 2. Gerenciador Universal de Perfis e Capacidades (Roles & Capabilities)
- Descobre automaticamente todas as capacidades registradas no site WordPress (nativas, Custom Post Types, taxonomias e plugins instalados).
- Permite marcar/desmarcar permissões de qualquer perfil com busca instantânea.
- Permite **criar novos perfis** (do zero ou clonando permissões de um perfil existente), **renomear perfis**, **excluir perfis customizados** e **registrar novas capacidades**.
- **Trava de segurança**: impede que o perfil `administrator` perca acidentalmente `manage_options` ou o acesso ao gerenciador de permissões.

### 3. Permissões Individuais por Usuário & Suspensão de Conta
- **Múltiplos perfis por usuário**: atribua mais de um perfil simultaneamente ao mesmo usuário.
- **Sobreposição granular por usuário (Permitir / Bloquear)**: conceda capacidades extras ou revogue capacidades específicas para um único usuário sem alterar o perfil dos demais.
- **Suspensão temporária de conta**: bloqueia o login do usuário e encerra todas as suas sessões ativas imediatamente sem excluir o usuário nem seus conteúdos.

### 4. Controle de Acesso a Menus do Painel (`wp-admin`)
- Oculta visualmente e bloqueia o acesso direto via URL (HTTP 403) a menus administrativos específicos do `wp-admin` por perfil de usuário.

---

## Instalação

### Via Git / Diretório de Plugins
```bash
cd wp-content/plugins
git clone https://github.com/SEU-USUARIO/wp-auditoria-permissoes.git
```

### Via Painel do WordPress (ZIP)
1. Compacte a pasta `wp-auditoria-permissoes` em um arquivo `.zip`.
2. No painel do WordPress, acesse **Plugins > Adicionar Novo > Enviar Plugin**.
3. Envie o arquivo e clique em **Ativar**.
4. Acesse o menu **Auditoria & Permissões** na barra lateral do `wp-admin`.

---

## Capacidades do Plugin

Ao ser ativado, o plugin cria duas capacidades (atribuídas automaticamente ao perfil `administrator`), permitindo delegar acesso granularmente:

- `manage_wpap_audit` — visualizar o dashboard, consultar e exportar logs de auditoria.
- `manage_wpap_permissions` — gerenciar perfis, capacidades, permissões individuais de usuários, restrições de menus e configurações.

---

## Extensibilidade (API & Hooks para Desenvolvedores)

### Registrar eventos customizados de auditoria
```php
if (class_exists('WPAP_Logger')) {
    WPAP_Logger::log(
        'custom',
        'minha_acao',
        'Descrição legível do evento executado.',
        array('antes' => 'valor_a', 'depois' => 'valor_b'),
        'meu_objeto',
        123,
        'Nome do Objeto',
        'info' // 'info' | 'warning' | 'critical'
    );
}
```

### Hooks disponíveis

| Hook | Tipo | Descrição |
| --- | --- | --- |
| `wpap_audit_custom_ajax` | Action | Disparado em requisições `admin-ajax.php` (quando habilitado nas configurações), recebendo `$ajax_action`. |
| `wpap_capabilities_grouped` | Filter | Permite adicionar ou reorganizar grupos de capacidades exibidos na matriz de permissões. |
| `wpap_capability_labels` | Filter | Permite registrar descrições amigáveis para capacidades customizadas de outros plugins/temas. |
| `wpap_client_ip` | Filter | Permite customizar a resolução de endereço IP do cliente (útil para proxies/load balancers específicos). |

Exemplo de integração com `wpap_capability_labels`:
```php
add_filter('wpap_capability_labels', function ($labels) {
    $labels['gerenciar_relatorios'] = 'Meu Plugin: Gerenciar relatórios gerenciais';
    return $labels;
});
```

---

## Estrutura de Arquivos

```text
wp-auditoria-permissoes/
├── assets/
│   ├── css/
│   │   ├── index.php
│   │   └── wpap-admin.css
│   ├── js/
│   │   ├── index.php
│   │   └── wpap-admin.js
│   └── index.php
├── includes/
│   ├── class-wpap-admin.php
│   ├── class-wpap-logger.php
│   ├── class-wpap-permissions.php
│   └── index.php
├── .gitignore
├── index.php
├── LICENSE
├── README.md
├── uninstall.php
└── wp-auditoria-permissoes.php
```

---

## Desinstalação

Ao **desativar** o plugin, os agendamentos do WP-Cron são removidos e os dados permanecem preservados.
Ao **excluir** o plugin pelo painel do WordPress, o arquivo `uninstall.php` remove automaticamente a tabela `{prefix}auditoria_logs`, as opções, os metadados de bloqueio e as capacidades criadas pelo plugin.

---

## Licença

Distribuído sob a licença **GPL-2.0-or-later**. Consulte o arquivo [LICENSE](LICENSE) para mais detalhes.
