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
        privacyNote: 'Saving these choices only opens the corresponding privacy confirmations; it does not enable either service. Threat data sharing depends on cloud service: enable cloud service first or together with it, and data sharing cannot run or report observations while cloud service is off.',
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
        introUpdated: 'The privacy notice has been updated. Please read it and confirm again: cloud services stay paused until you do, then resume with your existing settings.',
        items: {
          identity: {
            title: 'Identity and activation',
            summary: 'Reports this node\u2019s identity, version and license state so the cloud can enroll and authenticate it.',
            fields: 'node_name, node_key, cluster_id, machine_fingerprint, lb_version, edition, features, license_active, license_key',
            detail: 'Online activation additionally sends license_key; node credentials authenticate cloud requests.',
          },
          telemetry: {
            title: 'Operations and management',
            summary: 'Periodically reports runtime metrics, node identity and version, cluster node states, rule-pack and address-library versions, rule hit statistics and the last cloud backup time for centralized visibility.',
            fields: 'node_name, cluster_role, lb_version, cluster_id, node_key, cpu_percent, nodes, slave_count, slave_nodes, active_rules, requests_24h, blocked_24h, rule_pack_version, rule_packs, ip_feed_version, rule_hits, backup_last_at, crowd_opt_in, consent_version',
            detail: 'nodes carries name / role / state / last_seen / lb_version / health; slave_nodes carries name / version; rule_hits carries day / rule_id / hits / false_positives / action, without IPs, domains or URIs.',
          },
          backup: {
            title: 'Cloud backup',
            summary: 'A separate switch: once enabled separately, uploads configuration backup ciphertext and its metadata; backups are encrypted on this node and the cloud cannot decrypt them.',
            fields: 'backup_id, node_id, tenant_id, lb_version, created_at, sections, size_bytes, plaintext_sha256, plaintext_size, chunk_size, chunk_count, wrap_device, wrap_tenant',
            detail: 'Plaintext may contain rules, users, credentials and private keys, but it never leaves this node unencrypted.',
          },
          purpose: {
            title: 'Purpose',
            summary: 'Node enrollment and heartbeats, cloud management commands and results, managed rule and IP intelligence distribution.',
            fields: '',
            detail: 'The cloud agent can perform the same config reload, restart, IP-list and policy synchronization actions available in the panel.',
          },
          diagnostics: {
            title: 'Diagnostics receipt',
            summary: 'A diagnostics command issued from the cloud returns a one-shot snapshot of this node\u2019s runtime state for remote troubleshooting; it is sent only when the node receives that command.',
            fields: 'version, node_name, uptime_seconds, node_mode, edition, features, license_active, rule_packs, ip_feed, ip_feed.version, ip_feed.generated_at, ip_feed.tier1_count, ip_feed.tier2_count, ip_feed.synced_at, metrics, tasks, tasks.total, tasks.running, tasks.stopped_by_engine, command_caps, go_version, goroutines, mem_alloc_mb, load_avg, disk_free_mb, caddy_version, cluster_sync, cluster_sync.status, cluster_sync.last_sync_at, cluster_sync.slaves, cloud_link, cloud_link.connected, cloud_link.last_error, cloud_link.last_heartbeat_at, cert_summary, cert_summary.total, cert_summary.expiring_14d, cert_summary.expired, recent_errors',
            detail: 'Sub-fields of metrics and ip_feed mean the same as the heartbeat fields in \u201cOperations and management\u201d; the receipt contains no IPs, domains or URIs.',
          },
          security: {
            title: 'Transport and retention',
            summary: 'Cloud interactions use HTTPS and downloaded licenses and content are signature-verified; the cloud retains connection, command and result records.',
            fields: '',
            detail: 'Cloud backups keep your configured number of copies and roll-delete the oldest ciphertext; disabling the cloud service does not automatically delete existing cloud records.',
          },
          withdraw: {
            title: 'Withdrawal',
            summary: 'Disabling stops cloud-agent heartbeats and remote commands and turns off cloud backup and threat data sharing; Pro rule and address library updates and local effectiveness are not affected.',
            fields: '',
            detail: 'The local historical confirmation is retained and re-enabling requires confirmation again; existing cloud records are not deleted automatically.',
          },
        },
        ack: 'I have read and confirm the cloud service privacy notice ({version})',
        agreeBtn: 'Confirm and enable cloud service',
        viewClose: 'Close',
      },
      crowdConsent: {
        title: 'Threat data sharing',
        intro: 'Tell the LazySoft cloud which attack sources this node has blocked, so every node together keeps the malicious address library sharper. A source has to be blocked by at least 3 nodes within 24 hours before it enters the Lazy address library, where every licensed node can reference it in its own IP access-control policies.',
        items: {
          gain: {
            title: 'What you get',
            summary: 'The cloud cross-checks block records from all nodes: a source counts as reliable only when several nodes block it, and the more nodes take part, the more complete the list becomes. Attack sources other nodes run into also appear in the Lazy address library you can reference.',
            fields: '',
            detail: '',
          },
          report: {
            title: 'Attack sources only',
            summary: 'Only public addresses and attack traits this node has blocked: address, category, rule ID, hit count and observation time.',
            fields: 'full public source IPv4 address, IPv6 network address normalized to /64, attack category (category), rule ID (rule_id), aggregate hit count (hit_count), observation time (observed_at)',
            detail: '',
          },
          never: {
            title: 'What stays local',
            summary: 'Domains, URIs, request headers, request bodies and response content are never reported, so the cloud cannot learn your sites or business from what you share.',
            fields: 'domains (domain), URIs, request headers (headers), request bodies (body), response content, full requests, configuration backups',
            detail: '',
          },
          recipient: {
            title: 'Transfer and recipient',
            summary: 'Sent over HTTPS to the LazySoft cloud (region: {region}); shared observations and confirmation records are retained for the cross-checking and address-library updates described above.',
            fields: '',
            detail: 'You can request deletion of observations reported by this node.',
          },
          scope: {
            title: 'Scope',
            summary: 'Only blocks that happen after sharing is turned on are reported; earlier events are not backfilled. Each node opts in on its own and cluster sync does not enable sharing. Leaving it off does not affect local protection or your use of the Lazy address library.',
            fields: '',
            detail: '',
          },
          withdraw: {
            title: 'Turn off any time',
            summary: 'Turning it off stops reports; you can also request deletion of the records this node has already reported.',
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
