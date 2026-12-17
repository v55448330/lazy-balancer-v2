import type { LicenseFeature, LicenseFeatureCatalogEntry, LicenseOverview } from '@/types/license'

/** 后端能力目录的唯一前端读取口；缺失时 fail-closed，不从 features 重建目录。 */
export const featureCatalogEntries = (overview: LicenseOverview | null | undefined): LicenseFeatureCatalogEntry[] =>
  overview?.status.feature_catalog ?? []

/** 当前运行门状态；只有 feature_catalog 中的真实 enabled=true 才开放。 */
export const licenseFeatureEnabled = (overview: LicenseOverview | null | undefined, feature: LicenseFeature): boolean =>
  overview?.status.feature_catalog?.some((entry) => entry.key === feature && entry.enabled) === true
