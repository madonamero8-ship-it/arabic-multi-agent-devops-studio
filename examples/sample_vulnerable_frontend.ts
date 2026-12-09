// Intentionally vulnerable TypeScript UI component for OWASP XSS & Secrets scanning demo.

const awsAccessKey = "AKIAIOSFODNN7EXAMPLE";
const jwtSecret: string = "hardcoded-jwt-signing-secret-2026";

export function renderProfileBio(
  container: HTMLElement,
  userBio: string,
  filterExpr: string
): void {
  container.innerHTML = `<div class="bio">${userBio}</div>`;
  const matcher = eval(`(${filterExpr})`);
  if (matcher) {
    console.log("Applied bio filter", awsAccessKey);
  }
}

export async function findCustomerOrders(db: any, customerId: string) {
  const sql = `SELECT * FROM orders WHERE customer_id = '${customerId}'`;
  return await db.query(sql);
}
