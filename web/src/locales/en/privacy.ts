// Post-activation guidance and the two independent privacy consents; deep-merged by the i18n entry.
// Each consent body is organised as key points plus field details: every item carries a title, a one-or-two-sentence
// summary, a field-name list and a supplemental line; the shared PrivacyConsentDialog renders them and keeps the
// field details collapsed by default.
export default {
  app: {
    settings: {
      privacyConsent: {
        showDetails: 'Show field details',
        hideDetails: 'Hide field details',
      },
      proOnboarding: {
        title: 'Pro next steps',
        subtitle: 'Cloud service and threat data sharing have separate confirmations and remain off by default',
        intro: 'Pro is ready. Neither service is required for local Pro capabilities; you can configure them later.',
        cloudLabel: 'Cloud service',
        cloudHint: 'Review the cloud privacy notice first; the cloud agent does not connect before confirmation.',
        crowdLabel: 'Threat data sharing',
        crowdHint: 'Review the shared fields and withdrawal terms first; no observation is reported before confirmation.',
        privacyNote: 'Saving these choices only opens the corresponding privacy confirmations; it does not enable either service. Neither service enables the other.',
        dismiss: 'Not now',
        confirm: 'Continue setup',
        saved: 'Next-step choices saved',
      },
      license: {
        privacyTitle: 'Privacy and data sharing',
        privacyHint: 'Cloud connectivity and threat data sharing have separate confirmations and switches; local protection depends on neither.',
        crowdDataLabel: 'Threat data sharing',
        crowdDataHint: 'When enabled, reports full public source IPv4 addresses, IPv6 networks normalized to /64, attack categories, rule IDs, aggregate counts and observation times. Domains, URIs, headers, bodies and full requests are excluded. Withdraw and request deletion of reported observations at any time.',
        viewConsent: 'View data-sharing consent',
      },
      cloudConsent: {
        title: 'Cloud service privacy confirmation',
        intro: 'Before enabling the cloud service, see what travels between this node and the cloud, why, how it is protected and how to withdraw.',
        items: {
          identity: {
            title: 'Identity and activation',
            summary: 'Reports this node\u2019s identity, version and license state so the cloud can enroll and authenticate it.',
            fields: 'node_name, node_key, cluster_id, machine_fingerprint, lb_version, edition, features, license_active, license_key',
            detail: 'Online activation additionally sends license_key; node credentials authenticate cloud requests.',
          },
          telemetry: {
            title: 'Operations and management',
            summary: 'Periodically reports runtime metrics, cluster node states, rule and threat library versions, tasks and backup times for centralized visibility.',
            fields: 'uptime_seconds, cpu_percent, node_mode, nodes, slave_count, slave_nodes, active_rules, requests_24h, blocked_24h, rule_pack_version, rule_packs, ip_feed, rule_hits, release, tasks, backup_last_at, crowd_opt_in, consent_version',
            detail: 'nodes carries name / role / state / last_seen / lb_version / health; ip_feed carries version / generated_at / tier1_count / tier2_count / synced_at; release carries channel / latest_version / update_available / last_check_ok.',
          },
          backup: {
            title: 'Cloud backup',
            summary: 'A separate switch: once enabled separately, uploads configuration backup ciphertext and its metadata; backups are encrypted on this node and the cloud cannot decrypt them.',
            fields: 'backup_id, node_id, tenant_id, lb_version, created_at, sections, size_bytes, plaintext_sha256, plaintext_size, chunk_size, chunk_count, wrap_device, wrap_tenant',
            detail: 'Plaintext may contain rules, users, credentials and private keys, but it never leaves this node unencrypted.',
          },
          purpose: {
            title: 'Purpose',
            summary: 'Node enrollment and heartbeats, cloud management commands and results, managed rule and IP intelligence distribution, release checks.',
            fields: '',
            detail: 'The cloud agent can perform the same config reload, restart, IP-list and policy synchronization actions available in the panel.',
          },
          security: {
            title: 'Transport and retention',
            summary: 'Cloud interactions use HTTPS and downloaded licenses and content are signature-verified; the cloud retains connection, command and result records.',
            fields: '',
            detail: 'Cloud backups keep your configured number of copies and roll-delete the oldest ciphertext; disabling the cloud service does not automatically delete existing cloud records.',
          },
          withdraw: {
            title: 'Withdrawal',
            summary: 'Disabling stops cloud-agent heartbeats and remote commands, and also turns off cloud backup, threat data sharing and Lazy threat library auto-updates.',
            fields: '',
            detail: 'The local historical confirmation is retained and re-enabling requires confirmation again; existing cloud records are not deleted automatically.',
          },
        },
        ack: 'I have read and confirm the cloud service privacy notice ({version})',
        agreeBtn: 'Confirm and enable cloud service',
        viewClose: 'Close',
      },
      crowdConsent: {
        title: 'Threat data-sharing consent',
        intro: 'Review the shared fields, recipient, purpose, retention/deletion and withdrawal. Local protection does not depend on this choice.',
        items: {
          report: {
            title: 'Fields sent',
            summary: 'Only the address and attack signature of blocked sources: address, category, rule ID, hit count and observation time.',
            fields: 'full public source IPv4 address, IPv6 network address normalized to /64, attack category (category), rule ID (rule_id), aggregate hit count (hit_count), observation time (observed_at)',
            detail: '',
          },
          never: {
            title: 'Never sent',
            summary: 'Domains, URIs, request headers, request bodies, response content, full requests and configuration backups are never reported.',
            fields: 'domains (domain), URIs, request headers (headers), request bodies (body), response content, full requests, configuration backups',
            detail: '',
          },
          purpose: {
            title: 'Purpose',
            summary: 'The LazySoft cloud security service correlates block observations across nodes and validates threat intelligence; it is not a condition for unlocking local capabilities.',
            fields: '',
            detail: '',
          },
          recipient: {
            title: 'Recipient and retention',
            summary: 'The recipient is the LazySoft cloud security service (region: {region}); transport uses HTTPS, and shared observations and confirmation records are retained for that processing.',
            fields: '',
            detail: 'You can request deletion of observations reported by this node.',
          },
          scope: {
            title: 'Scope',
            summary: 'This node only, covering new observations aggregated while enabled after confirmation; earlier events are not backfilled.',
            fields: '',
            detail: 'Each node confirms independently; cluster sync does not enable sharing.',
          },
          withdraw: {
            title: 'Withdrawal',
            summary: 'Disable at any time to stop subsequent reports immediately, optionally requesting deletion of observations already reported by this node.',
            fields: '',
            detail: 'The local historical confirmation is retained; re-enabling requires confirmation again.',
          },
        },
        ack: 'I have read and accept the threat data-sharing consent ({version})',
        agreeBtn: 'Accept and enable sharing',
        viewClose: 'Close',
        regions: {
          global: 'Global',
          cn: 'China',
        },
      },
    },
  },
}
