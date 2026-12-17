// Defense slice locale tree. Main integrator deep-merges app into settings/common/security dictionaries.
export default {
  app: {
    taskNames: {
      managedDefenseUpdate: 'Managed Defense Service update',
    },
    taskDesc: {
      managedDefenseUpdate: 'Coordinates managed rule packs and global IP intelligence every 6 hours only after explicit scheduling; retains stable versions, errors and last-known-good per content type',
    },
    views: {
      secRules: {
        lib: {
          managedDefenseService: 'Managed Defense Service',
          managedWafLibrary: 'Lazy intelligence rule library',
          managedIpLibrary: 'Lazy threat address library',
          managedIpLibraryScope: 'Delivered by the master to every HTTP rule and IP precheck; per-rule trust and allow exemptions are unchanged, and slaves receive the same version through cluster sync',
          policyUsage: 'Policy usage and exclusions',
          notInstalled: 'Not installed',
        },
      },
    },
    settings: {
      license: {
        dialogTitle: 'License management',
        dialogSubtitle: 'Manage license status, activation and the complete Pro capability catalog',
        manageEntry: 'License management',
        cloudEntry: 'Cloud & sharing',
        cloudDialogTitle: 'Cloud services & sharing',
        cloudDialogSubtitle: 'Manage cloud connection, content synchronization and privacy data sharing',
        cloudOptInUnavailable: 'The current license does not include cloud management; this control is read-only',
        managedDefenseUnavailable: 'The current license includes neither managed rule packs nor IP intelligence',
        privacyTitle: 'Privacy and data sharing',
        privacyHint: 'This is a voluntary outbound-data choice, not a prerequisite for local protection. Disabling sharing does not affect installed rule packs or IP intelligence.',
        crowdDataLabel: 'Threat data sharing',
        crowdDataHint: 'When enabled, blocked public source IPs (anonymized), attack categories, rule IDs, hit counts and timestamps are sent to the cloud. Domains, URIs and request content are excluded. You can withdraw and request deletion of reported observations.',
        crowdUnavailable: 'The current license does not include threat data sharing; sharing remains off and no observations are sent',
        viewConsent: 'View data-sharing consent',
        capabilityNames: {
          cloud_backup: 'Cloud backup',
          managed_nodes: 'Managed nodes',
          cloud_connection: 'Cloud connection',
        },
        featureNames: {
          commercial_waf: 'Lazy intelligence rule library',
          commercial_ip: 'Lazy threat address library',
          cloud_mgmt: 'Multi-cluster cloud management',
          security_audit: 'Cloud security checks',
          crowd_telemetry: 'Threat intelligence sharing',
        },
        managedDefense: {
          title: 'Managed Defense Service',
          policyVersion: 'Policy version',
          rulePacks: 'Lazy intelligence rule library',
          ipFeed: 'Lazy threat address library',
          lastKnownGood: 'Last-known-good',
          syncNow: 'Sync now',
          errors: {
            not_activated: 'Not activated',
            offline_no_credentials: 'Offline license has no cloud credentials',
            manifest_key_missing: 'Manifest verification key is missing',
            cloud_not_configured: 'Cloud origin is not configured',
            role_skipped: 'Not run in this node role',
            cloud_unreachable: 'Cloud is temporarily unreachable',
            reload_failed: 'Content is installed but config reload failed; retry is pending',
            sync_failed: 'Synchronization or signature verification failed',
            update_service_expired: 'Content update service expired',
          },
        },
      },
      proOnboarding: {
        crowdLabel: 'Threat data sharing',
        crowdHint: 'Voluntarily sends anonymized block observations. You must review and accept the data-sharing consent; nothing is sent without consent.',
      },
      crowdConsent: {
        title: 'Threat data-sharing consent',
        intro: 'Review what is sent, the recipient, purpose and withdrawal options. Local protection does not depend on this choice.',
        bulletReport: 'Sent: blocked public source IPs (anonymized), attack categories, rule IDs, hit counts and observation times.',
        bulletNever: 'Never sent: domains, URIs, request headers, request bodies, response content or configuration backups.',
        bulletPurpose: 'Purpose: the cloud security service validates threat-intelligence quality and processes shared observations; this is not a condition for unlocking local capabilities.',
        bulletRecipient: 'Recipient: LazySoft cloud security service (region: {region}), retaining only records needed for that processing.',
        bulletScope: 'Scope: this node only and only while enabled. Each node chooses independently; sharing is never enabled through cluster sync.',
        bulletWithdraw: 'Withdrawal: disable at any time, optionally requesting deletion of observations already reported by this node.',
        ack: 'I have read and accept the threat data-sharing consent ({version})',
        agreeBtn: 'Accept and enable sharing',
        viewClose: 'Close',
        regions: {
          global: 'Global',
        },
      },
    },
    security: {
      policies: {
        common: {
          cloudFeedScopeLine: 'Managed IP intelligence is delivered by the master to every HTTP rule and IP precheck, then synchronized to slaves. Trust here applies only to sites bound to this rule.',
        },
        waf: {
          rulePacksLabel: 'Defense rule packs',
          rulePacksProRequired: 'Managed Defense Service requires the corresponding entitlement; review it in License & Cloud. After activation, select rule scope, detection-only and per-rule exclusions here.',
          managedRulePackTip: 'Select groups or individual rules, use detection-only for a pack, and add path-prefix or source-IP exclusions per rule. Stage-0 trust and allow exemption order is unchanged. Only rule metadata is shown; plaintext rules are never exposed.',
        },
      },
    },
  },
}
