<?php

/**
 * Admin Interface Class
 * 
 * File: includes/admin-interface.php
 */

if (!defined('ABSPATH')) {
  exit;
}

class SpamDetective_AdminInterface
{

  public function display_page()
  {
    $active_tab = isset($_GET['tab']) ? sanitize_text_field($_GET['tab']) : 'analysis';
?>
    <div class="wrap spam-detective-wrap">
      <div class="spam-detective-header">
        <h1 class="spam-detective-title">Spam User Detective</h1>
      </div>
      <p class="spam-detective-description">Detect and manage suspicious user accounts based on patterns commonly used by bots and spammers.</p>

      <nav class="nav-tab-wrapper">
        <a href="<?php echo esc_url(admin_url('users.php?page=spam-user-detective&tab=analysis')); ?>"
           class="nav-tab <?php echo $active_tab === 'analysis' ? 'nav-tab-active' : ''; ?>">
          Analysis
        </a>
        <a href="<?php echo esc_url(admin_url('users.php?page=spam-user-detective&tab=settings')); ?>"
           class="nav-tab <?php echo $active_tab === 'settings' ? 'nav-tab-active' : ''; ?>">
          Settings
        </a>
      </nav>

      <?php if ($active_tab === 'analysis'): ?>
        <?php $this->display_backup_warning(); ?>
        <div class="spam-detective-content-full">
          <?php $this->display_analysis_controls(); ?>
          <?php $this->display_results_container(); ?>
        </div>
      <?php else: ?>
        <?php $this->display_settings_tab(); ?>
      <?php endif; ?>
    </div>
  <?php
  }

  private function display_settings_tab()
  {
    $settings = get_option('spam_detective_settings', []);
  ?>
    <div class="spam-detective-settings-tab">
      <div class="settings-layout">
        <div class="settings-main">

          <!-- Detection Methods -->
          <div class="settings-card">
            <h2>Detection Methods</h2>

            <div class="settings-section">
              <h3>Basic Detection</h3>
              <p class="section-description">Core detection methods (always enabled)</p>
              <ul class="detection-list">
                <li><span class="status-dot enabled"></span> Username pattern analysis</li>
                <li><span class="status-dot enabled"></span> Email pattern analysis</li>
                <li><span class="status-dot enabled"></span> Display name analysis</li>
                <li><span class="status-dot enabled"></span> Bulk registration detection</li>
                <li><span class="status-dot enabled"></span> Registration burst detection</li>
                <li><span class="status-dot enabled"></span> User activity analysis</li>
              </ul>
            </div>

            <div class="settings-section">
              <h3>Advanced Detection</h3>
              <p class="section-description">Additional detection methods for better accuracy</p>

              <label class="toggle-row">
                <input type="checkbox" id="enable-disposable" <?php checked(!empty($settings['enable_disposable_check'])); ?>>
                <span class="toggle-label">Disposable Email Detection</span>
                <span class="toggle-info"><?php echo class_exists('SpamDetective_DisposableEmailChecker') ? '(' . SpamDetective_DisposableEmailChecker::get_domain_count() . ' known providers)' : ''; ?></span>
              </label>

              <label class="toggle-row">
                <input type="checkbox" id="enable-entropy" <?php checked(!empty($settings['enable_entropy_check'])); ?>>
                <span class="toggle-label">Username Entropy Analysis</span>
                <span class="toggle-info">Detects random/bot-generated names</span>
              </label>

              <label class="toggle-row">
                <input type="checkbox" id="enable-homoglyph" <?php checked(!empty($settings['enable_homoglyph_check'])); ?>>
                <span class="toggle-label">Unicode Homoglyph Detection</span>
                <span class="toggle-info">Detects spoofing attempts with lookalike characters</span>
              </label>

              <label class="toggle-row">
                <input type="checkbox" id="enable-similarity" <?php checked(!empty($settings['enable_similarity_check'])); ?>>
                <span class="toggle-label">Username Similarity Check</span>
                <span class="toggle-info">Finds username clusters (resource intensive)</span>
              </label>

              <label class="toggle-row">
                <input type="checkbox" id="track-registration-ip" <?php checked(!empty($settings['track_registration_ip'])); ?>>
                <span class="toggle-label">Track Registration IP</span>
                <span class="toggle-info">Enables IP velocity detection for new registrations</span>
              </label>
            </div>

            <div class="settings-section">
              <h3>External API Checks</h3>
              <p class="section-description">These checks query external services (requires internet connection)</p>

              <label class="toggle-row master-toggle">
                <input type="checkbox" id="enable-external" <?php checked(!empty($settings['enable_external_checks'])); ?>>
                <span class="toggle-label">Enable External Checks</span>
                <span class="toggle-info">Master toggle for all external APIs</span>
              </label>

              <div class="sub-toggles" <?php echo empty($settings['enable_external_checks']) ? 'style="opacity:0.5;pointer-events:none;"' : ''; ?>>
                <label class="toggle-row">
                  <input type="checkbox" id="enable-stopforumspam" <?php checked(!empty($settings['enable_stopforumspam'])); ?>>
                  <span class="toggle-label">StopForumSpam API</span>
                  <span class="toggle-info">Free spam database lookup</span>
                </label>

                <label class="toggle-row">
                  <input type="checkbox" id="enable-mx-check" <?php checked(!empty($settings['enable_mx_check'])); ?>>
                  <span class="toggle-label">Email MX Record Validation</span>
                  <span class="toggle-info">Checks if email domain is valid</span>
                </label>

                <label class="toggle-row">
                  <input type="checkbox" id="enable-gravatar" <?php checked(!empty($settings['enable_gravatar_check'])); ?>>
                  <span class="toggle-label">Gravatar Check</span>
                  <span class="toggle-info">Having a Gravatar reduces risk score</span>
                </label>
              </div>
            </div>

            <div class="settings-section">
              <h3><?php esc_html_e('Uninstall', 'spam-user-detective'); ?></h3>
              <label class="toggle-row">
                <input type="checkbox" id="keep-data" <?php checked('yes', get_option('spam_detective_keep_data')); ?>>
                <span class="toggle-label"><?php esc_html_e('Keep data when the plugin is deleted', 'spam-user-detective'); ?></span>
                <span class="toggle-info"><?php esc_html_e('When unticked, deleting the plugin from the Plugins screen also removes its settings and data.', 'spam-user-detective'); ?></span>
              </label>
            </div>

            <div class="settings-actions">
              <button id="save-detection-settings" class="button button-primary">Save Settings</button>
              <span id="settings-saved-notice" class="saved-notice" style="display:none;">Settings saved!</span>
            </div>
          </div>

          <!-- Risk Thresholds -->
          <div class="settings-card">
            <h2>Risk Thresholds</h2>
            <p class="section-description">Configure the score thresholds for risk levels</p>

            <div class="threshold-row">
              <label>
                <span class="threshold-label high">High Risk</span>
                <input type="number" id="threshold-high" value="<?php echo esc_attr($settings['risk_threshold_high'] ?? 70); ?>" min="1" max="200">
                <span class="threshold-info">Score ≥ this value</span>
              </label>
            </div>

            <div class="threshold-row">
              <label>
                <span class="threshold-label medium">Medium Risk</span>
                <input type="number" id="threshold-medium" value="<?php echo esc_attr($settings['risk_threshold_medium'] ?? 40); ?>" min="1" max="200">
                <span class="threshold-info">Score ≥ this value</span>
              </label>
            </div>

            <div class="threshold-row">
              <label>
                <span class="threshold-label low">Low Risk</span>
                <input type="number" id="threshold-low" value="<?php echo esc_attr($settings['risk_threshold_low'] ?? 25); ?>" min="1" max="200">
                <span class="threshold-info">Score ≥ this value (minimum to flag)</span>
              </label>
            </div>
          </div>

        </div>

        <div class="settings-sidebar">

          <!-- Domain Lists -->
          <div class="settings-card">
            <h2>Whitelisted Domains</h2>
            <p class="section-description">Domains that will never be flagged</p>
            <div id="whitelisted-domains" class="domain-list">
              <?php
              $whitelist = get_option('spam_detective_whitelist', []);
              foreach ($whitelist as $domain) {
                echo '<span class="domain-tag whitelist">' . esc_html($domain) . ' <button class="remove-domain" data-domain="' . esc_attr($domain) . '" data-type="whitelist">&times;</button></span>';
              }
              ?>
            </div>
            <div class="domain-input">
              <input type="text" id="new-whitelist-domain" placeholder="example.com">
              <button id="add-whitelist" class="button">Add</button>
            </div>
          </div>

          <div class="settings-card">
            <h2>Suspicious Domains</h2>
            <p class="section-description">Domains that will always be flagged</p>
            <div id="suspicious-domains" class="domain-list">
              <?php
              $suspicious = get_option('spam_detective_suspicious_domains', []);
              foreach ($suspicious as $domain) {
                echo '<span class="domain-tag suspicious">' . esc_html($domain) . ' <button class="remove-domain" data-domain="' . esc_attr($domain) . '" data-type="suspicious">&times;</button></span>';
              }
              ?>
            </div>
            <div class="domain-input">
              <input type="text" id="new-suspicious-domain" placeholder="spam-domain.com">
              <button id="add-suspicious" class="button">Add</button>
            </div>
          </div>

          <!-- Import/Export -->
          <div class="settings-card">
            <h2>Import / Export</h2>

            <div class="settings-section">
              <h3>Export Domain Lists</h3>
              <button id="export-domains" class="button">Export as JSON</button>
            </div>

            <div class="settings-section">
              <h3>Import Domain Lists</h3>
              <input type="file" id="import-file" accept=".json">
              <div class="import-options">
                <label><input type="radio" name="import_mode" value="replace" checked> Replace existing</label>
                <label><input type="radio" name="import_mode" value="merge"> Merge with existing</label>
              </div>
              <button id="import-domains" class="button">Import</button>
              <div id="import-status" class="import-status" style="display:none;"></div>
            </div>
          </div>

          <!-- Cache Management -->
          <div class="settings-card">
            <h2>Cache Management</h2>
            <p class="section-description">Analysis results are cached for 24 hours</p>
            <button id="clear-all-cache" class="button">Clear All Cache</button>
          </div>

          <!-- Protected Roles -->
          <div class="settings-card">
            <h2>Protected Roles</h2>
            <p class="section-description">These roles cannot be deleted</p>
            <div class="role-list">
              <span class="role-tag">Administrator</span>
              <span class="role-tag">Editor</span>
              <?php if (class_exists('WooCommerce')): ?>
                <span class="role-tag">Shop Manager</span>
              <?php endif; ?>
            </div>
          </div>

        </div>
      </div>
    </div>
  <?php
  }

  private function display_backup_warning()
  {
  ?>
    <div class="notice notice-warning backup-warning">
      <p>
        <strong>Important:</strong> Please create a full backup of your website before using this tool.
        While we use multiple checks to identify spam accounts, false positives are always possible.
        Having a backup ensures you can restore legitimate users if they are accidentally removed.
      </p>
      <?php if (class_exists('WooCommerce')): ?>
        <p>
          <strong>WooCommerce Notice:</strong> Users with orders will be flagged but protected from deletion by default.
          Use "Force Delete" option with extreme caution.
        </p>
      <?php endif; ?>
    </div>
  <?php
  }

  private function display_analysis_controls()
  {
  ?>
    <div class="spam-detective-card">
      <h2>Analysis Controls</h2>
      <div class="analysis-buttons">
        <button id="analyze-users" class="button button-primary">Analyze All Users</button>
        <button id="quick-scan" class="button button-secondary">Quick Scan (Last 100)</button>
        <button id="clear-cache" class="button button-secondary">Clear Analysis Cache</button>
      </div>
      <div id="analysis-progress" class="analysis-progress" style="display:none;">
        <p>Analyzing users...</p>
        <div class="progress-bar">
          <div class="progress-fill"></div>
        </div>
      </div>
    </div>
  <?php
  }

  private function display_results_container()
  {
  ?>
    <div id="results-container" class="spam-detective-card" style="display:none;">
      <h2>Suspicious Users Found</h2>

      <div class="analysis-summary">
        <div class="summary-stat">
          <span class="stat-number" id="total-suspicious">0</span>
          <span class="stat-label">Suspicious Users</span>
        </div>
        <div class="summary-stat">
          <span class="stat-number" id="high-confidence">0</span>
          <span class="stat-label">High Confidence</span>
        </div>
        <div class="summary-stat">
          <span class="stat-number" id="suspicious-domains">0</span>
          <span class="stat-label">Bad Domains</span>
        </div>
        <div class="summary-stat">
          <span class="stat-number" id="protected-users">0</span>
          <span class="stat-label">Protected Users</span>
        </div>
      </div>

      <div class="filter-section">
        <h3>Filter by Risk Factor</h3>
        <div class="filter-controls">
          <select id="risk-factor-filter" class="filter-select">
            <option value="">All Risk Factors</option>
            <optgroup label="High Priority">
              <option value="Known spam domain">Known spam domain</option>
              <option value="No display name">No display name</option>
              <option value="Disposable/temporary email">Disposable email</option>
              <option value="StopForumSpam">StopForumSpam flagged</option>
              <option value="Invalid email domain">Invalid email domain (no MX)</option>
              <option value="Unicode homoglyphs">Unicode homoglyphs</option>
              <option value="registration velocity">High IP velocity</option>
              <option value="Mass registration burst">Mass registration burst</option>
              <option value="Bulk registration">Bulk registration</option>
            </optgroup>
            <optgroup label="Username Patterns">
              <option value="Suspicious username pattern">Suspicious username pattern</option>
              <option value="Random username">Random username</option>
              <option value="High entropy">High entropy username</option>
              <option value="Sequential username">Sequential username</option>
              <option value="Keyboard pattern">Keyboard pattern</option>
              <option value="username cluster">Username cluster</option>
            </optgroup>
            <optgroup label="Email Patterns">
              <option value="Generic email pattern">Generic email pattern</option>
              <option value="Email with trailing numbers">Email with trailing numbers</option>
              <option value="Suspicious domain extension">Suspicious domain extension</option>
              <option value="Suspicious TLD">Suspicious TLD</option>
              <option value="Very short email">Very short email prefix</option>
              <option value="Numeric email">Numeric email prefix</option>
            </optgroup>
            <optgroup label="Profile Issues">
              <option value="Fake name">Fake name used</option>
              <option value="Numeric name">Numeric name fields</option>
              <option value="Single character name">Single character name</option>
              <option value="Generic display name">Generic display name</option>
              <option value="No Gravatar">No Gravatar</option>
            </optgroup>
            <optgroup label="Activity">
              <option value="No activity">No activity after 30 days</option>
            </optgroup>
          </select>
          <select id="risk-level-filter" class="filter-select">
            <option value="">All Risk Levels</option>
            <option value="high">High Risk Only</option>
            <option value="medium">Medium Risk Only</option>
            <option value="low">Low Risk Only</option>
          </select>
          <button id="clear-filters" class="button">Clear Filters</button>
          <span id="filter-count" class="filter-count"></span>
        </div>
      </div>

      <div class="bulk-actions">
        <div class="bulk-select-actions">
          <button id="select-all-high" class="button">Select All High Confidence</button>
          <button id="select-all-deletable" class="button">Select All Deletable</button>
          <button id="select-all-suspicious" class="button">Select All Suspicious</button>
        </div>

        <div class="bulk-main-actions">
          <button id="delete-selected" class="button button-primary delete-button">Delete Selected</button>
          <label class="force-delete-option">
            <input type="checkbox" id="force-delete-checkbox"> Force delete users with orders
          </label>
          <span id="selected-count" class="selected-count">0 selected</span>
        </div>

        <div class="bulk-export-actions">
          <button id="export-selected" class="button">Export Selected (CSV)</button>
          <button id="export-all" class="button">Export All Results (CSV)</button>
        </div>
      </div>

      <div class="tablenav">
        <div class="tablenav-pages">
          <span class="displaying-num" id="displaying-num">0 items</span>
        </div>
      </div>

      <table class="wp-list-table widefat fixed striped users">
        <thead>
          <tr>
            <th class="manage-column column-cb check-column">
              <input type="checkbox" id="select-all-checkbox">
            </th>
            <th>Status</th>
            <th>Risk Level</th>
            <th>Username</th>
            <th>Email</th>
            <th>Display Name</th>
            <th>Registration Date</th>
            <th>Risk Factors</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody id="suspicious-users-list">
          <!-- Results will be populated here -->
        </tbody>
      </table>
    </div>
  <?php
  }

}
