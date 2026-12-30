// Defense slice locale tree. Main integrator deep-merges app into settings/common/security dictionaries.
export default {
  app: {
    taskNames: {
      managedDefenseUpdate: 'Pro threat library update',
    },
    taskDesc: {
      managedDefenseUpdate: 'Coordinates the threat rule and threat address libraries on the update schedule; does not run while both automatic update switches are off; retains stable versions, errors and last-known-good per content type',
    },
    views: {
      secRules: {
        lib: {
          managedDefenseService: 'Managed Defense Service',
          managedLibrary: 'Pro threat library',
          managedLibraryScope: 'Threat rule and address libraries share one update task and update entry',
          cloudServicesOffNote: 'Cloud services are turned off: threat data sharing, cloud backup and remote management are paused; Pro threat library updates are unaffected.',
          managedWafLibrary: 'Threat rule library',
          managedWafLibraryScope: 'Choose rule packs and per-rule exclusions per policy',
          managedIpLibrary: 'Threat address library',
          managedIpLibraryScope: 'Reference signed tier-1/tier-2 address lists per policy',
          managedRuleCount: '{count} rules',
          managedIpAddressCount: '{count} entries',
          managedSourceSection: 'Content sources',
          managedDialogSubtitle: 'Review the Pro threat library shared schedule, content summaries and task logs, or update now',
          managedAutoUpdateOffConfirm: 'When disabled, the Pro threat library will not update automatically on the schedule. You can still update immediately from update details.',
          managedSourceAutoUpdateOffConfirm: 'When disabled, {name} will no longer update automatically on the update schedule. The other source and shared task keep their settings, and Update now remains available.',

          managedAutoUpdateOnConfirm: 'When enabled, the Pro threat library will automatically check for and install updates for content with auto-update enabled on the shared schedule.',

          managedSourceAutoUpdateOnConfirm: 'When enabled, {name} will be pulled and updated automatically on the shared update schedule.',
          managedSourceAutoUpdateAria: '{name} automatic updates',
          managedContentStatus: 'Content status',
          managedContentLoading: 'Loading managed content versions and status',
          managedContentLoadFailed: 'Managed content could not be loaded, so installed versions are unknown. Retry later',
          managedContentRefreshFailed: 'Managed content refresh failed; versions and status below are from the last successful read',
          managedLogLoadFailed: 'Task logs could not be loaded; retry later',
          managedUpdateLog: 'Pro threat library update log',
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
        crowdUnavailable: 'The current license does not include threat data sharing; sharing remains off and no observations are sent',
        capabilityNames: {
          cloud_backup: 'Cloud backup',
          managed_nodes: 'Managed nodes',
          cloud_connection: 'Cloud connection',
        },
        featureNames: {
          commercial_waf: 'Threat rule library',
          commercial_ip: 'Threat address library',
          cloud_mgmt: 'Multi-cluster cloud management',
          security_audit: 'Cloud security checks',
          crowd_telemetry: 'Threat intelligence sharing',
        },
        managedDefense: {
          title: 'Managed Defense Service',
          rulePacks: 'Threat rule library',
          ipFeed: 'Threat address library',
          lastKnownGood: 'Last-known-good',
          syncNow: 'Sync now',
          syncFailed: 'Cloud synchronization failed',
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
            cloud_services_off: 'Cloud services off',
          },
        },
      },
    },
    security: {
      policies: {
        lazyAddressRefs: {
          optionTier1: 'Lazy address library (tier 1)',
          optionTier2: 'Lazy address library (tier 2)',
          optionUnlicensed: 'Unlicensed',
          optionRamDiskMissing: 'RAM disk not mounted',
          optionNotInstalled: 'Not updated',
          optionCloudServicesOff: 'Cloud services off',
          optionUnavailable: 'Status unknown',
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
