// Reseller packages (administrators) and a reseller's limits and allocation.
import { request, User } from "./api";

export interface ResellerTerms {
  max_accounts: number; max_disk_mb: number; max_bandwidth_mb: number; // 0 = unlimited
  allow_overcommit: boolean; can_manage_packages: boolean; can_impersonate: boolean;
}
export interface ResellerPkg extends ResellerTerms { id: number; name: string; resellers: number }
export interface ResellerOverview {
  limits: ResellerTerms & { reseller_package_id: number | null; package_name: string | null };
  used: { accounts: number; suspended: number; disk_mb: number; bandwidth_mb: number; packages: number };
}

export const resellers = {
  packages: () => request<{ reseller_packages: ResellerPkg[] }>("GET", "/reseller-packages"),
  create: (b: Partial<ResellerPkg>) => request<{ reseller_package: ResellerPkg }>("POST", "/reseller-packages", b),
  update: (id: number, b: Partial<ResellerPkg>) => request<{ reseller_package: ResellerPkg }>("PUT", `/reseller-packages/${id}`, b),
  remove: (id: number) => request<void>("DELETE", `/reseller-packages/${id}`),
  overview: (accountId: number) => request<ResellerOverview>("GET", `/accounts/${accountId}/reseller`),
  // 0 takes the package away: the reseller is then unlimited
  assign: (accountId: number, reseller_package_id: number) => request<{ account: User }>("PATCH", `/accounts/${accountId}`, { reseller_package_id }),
};

export const mb = (n: number) => (n === 0 ? "Unlimited" : n >= 1024 ? `${+(n / 1024).toFixed(1)} GB` : `${n} MB`);
