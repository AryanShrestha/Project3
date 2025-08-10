// ---------- Domain Models ----------
class PaymentRequest {
    String customerId;      // UUID-like
    String orderId;         // UUID-like
    String cardToken;       // tokenized; not raw PAN
    BigDecimal amount;      // >= 0.01, <= businessLimit
    String currency;        // ISO 4217
    String note;            // optional, length-limited
}

class PaymentRecord {
    String paymentId;       // generated server-side
    String customerId;
    String orderId;
    BigDecimal amount;
    String currency;
    String gatewayTxnId;    // returned by gateway
    Instant createdAt;
    String status;          // AUTHORIZED, CAPTURED, FAILED
}

// ---------- Validation Utilities ----------
final class Validate {
    static String requireUuid(String s, String field) { /* check format; throw if invalid */ }
    static BigDecimal requireAmount(BigDecimal a) { /* bounds check, scale(2), throw if invalid */ }
    static String requireCurrency(String c) { /* allowlist: ["USD","EUR",...] */ }
    static String sanitizeNote(String n) { /* length <= 200; remove control chars */ }
}

// ---------- DataSource Provider (least privilege) ----------
class DataSources {
    static DataSource paymentWriter(); // INSERT/CAPTURE privileges
    static DataSource paymentReader(); // SELECT-only privileges
}

// ---------- DAO with Parameterized Queries ----------
class PaymentDao {
    private final DataSource writer = DataSources.paymentWriter();
    private final DataSource reader = DataSources.paymentReader();

    PaymentRecord insertAuthorized(PaymentRecord r) throws SQLException {
        final String sql = """
            INSERT INTO payments (payment_id, customer_id, order_id, amount, currency, gateway_txn_id, created_at, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """;
        try (Connection conn = writer.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {

            conn.setAutoCommit(false);
            ps.setString(1, r.paymentId);
            ps.setString(2, r.customerId);
            ps.setString(3, r.orderId);
            ps.setBigDecimal(4, r.amount);
            ps.setString(5, r.currency);
            ps.setString(6, r.gatewayTxnId);
            ps.setTimestamp(7, Timestamp.from(r.createdAt));
            ps.setString(8, r.status);

            ps.executeUpdate();
            conn.commit();
            return r;
        } catch (SQLException e) {
            // Log with structured, non-sensitive details; do NOT echo inputs to logs
            // Optionally audit event
            throw e;
        }
    }

    Optional<PaymentRecord> findByOrderId(String orderId) throws SQLException {
        final String sql = "SELECT payment_id, customer_id, order_id, amount, currency, gateway_txn_id, created_at, status FROM payments WHERE order_id = ?";
        try (Connection conn = reader.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, orderId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) return Optional.empty();
                PaymentRecord pr = mapRow(rs);
                return Optional.of(pr);
            }
        }
    }

    private PaymentRecord mapRow(ResultSet rs) throws SQLException {
        PaymentRecord pr = new PaymentRecord();
        pr.paymentId = rs.getString("payment_id");
        pr.customerId = rs.getString("customer_id");
        pr.orderId = rs.getString("order_id");
        pr.amount = rs.getBigDecimal("amount");
        pr.currency = rs.getString("currency");
        pr.gatewayTxnId = rs.getString("gateway_txn_id");
        pr.createdAt = rs.getTimestamp("created_at").toInstant();
        pr.status = rs.getString("status");
        return pr;
    }
}

// ---------- Service Layer (validates before DAO) ----------
class PaymentService {
    private final PaymentDao dao;
    private final PaymentGateway gateway;

    PaymentService(PaymentDao dao, PaymentGateway gateway) { this.dao = dao; this.gateway = gateway; }

    PaymentRecord authorizePayment(PaymentRequest req) {
        // 1) Validate & normalize inputs (reject early on invalid)
        String customerId = Validate.requireUuid(req.customerId, "customerId");
        String orderId    = Validate.requireUuid(req.orderId, "orderId");
        BigDecimal amount = Validate.requireAmount(req.amount);
        String currency   = Validate.requireCurrency(req.currency);
        String note       = Validate.sanitizeNote(req.note);

        // 2) Call gateway with token (no sensitive data stored here)
        GatewayResponse gr = gateway.authorize(req.cardToken, amount, currency);

        // 3) Build record with server-generated ID
        PaymentRecord rec = new PaymentRecord();
        rec.paymentId   = UUID.randomUUID().toString();
        rec.customerId  = customerId;
        rec.orderId     = orderId;
        rec.amount      = amount;
        rec.currency    = currency;
        rec.gatewayTxnId = gr.txnId;
        rec.createdAt   = Instant.now();
        rec.status      = gr.approved ? "AUTHORIZED" : "FAILED";

        // 4) Persist via parameterized DAO
        try {
            return dao.insertAuthorized(rec);
        } catch (SQLException e) {
            // Surface generic error to caller; do not leak SQL details
            throw new PaymentPersistenceException("Failed to persist payment record.");
        }
    }

    Optional<PaymentRecord> getPaymentByOrder(String orderId) {
        String safeOrderId = Validate.requireUuid(orderId, "orderId");
        try {
            return dao.findByOrderId(safeOrderId);
        } catch (SQLException e) {
            throw new PaymentReadException("Failed to read payment record.");
        }
    }
}
