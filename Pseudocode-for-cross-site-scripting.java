// ---------- Security Filter to Set CSP & Security Headers ----------
class SecurityHeadersFilter implements HttpFilter {

    @Override
    void doFilter(HttpRequest req, HttpResponse res, FilterChain chain) {
        // Block inline scripts; allow only hashed or nonce-based scripts if needed
        String csp = "default-src 'self'; " +
                     "script-src 'self'; " +
                     "object-src 'none'; " +
                     "base-uri 'self'; " +
                     "frame-ancestors 'none'; " +
                     "img-src 'self' data:; " +
                     "style-src 'self'; " +
                     "upgrade-insecure-requests";

        res.setHeader("Content-Security-Policy", csp);
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
        res.setHeader("X-Frame-Options", "DENY"); // or use CSP frame-ancestors

        chain.doFilter(req, res);
    }
}

// ---------- Output Encoding Utilities ----------
final class Encode {
    static String html(String s)        { /* encode &,<,>,",',/ */ }
    static String attr(String s)        { /* attribute context encoding */ }
    static String urlParam(String s)    { /* percent-encode */ }
    // NEVER build JS strings from user input; avoid needing jsString()
}

// ---------- Controller that Renders Payment Confirmation ----------
class PaymentController {

    private final PaymentService service;
    private final TemplateEngine views; // auto-escaping enabled

    View paymentConfirmation(HttpRequest req) {
        String orderId = req.getQueryParam("orderId");
        Optional<PaymentRecord> opt = service.getPaymentByOrder(orderId);

        if (opt.isEmpty()) {
            // Render generic error view; no raw input echoed
            return views.render("error.html", Map.of("message", "Order not found."));
        }

        PaymentRecord pr = opt.get();

        // DO NOT trust user-controlled fields; encode before rendering
        Map<String,Object> model = new HashMap<>();
        model.put("paymentId",   Encode.html(pr.paymentId));
        model.put("orderId",     Encode.html(pr.orderId));
        model.put("amount",      pr.amount);   // numeric; format server-side
        model.put("currency",    Encode.html(pr.currency));
        model.put("status",      Encode.html(pr.status));

        // Example of user-supplied optional note
        String safeNote = Encode.html(Validate.sanitizeNote(req.getFormField("note")));
        model.put("note", safeNote);

        // If linking to a details page, encode URL params
        String detailsHref = "/payment/details?orderId=" + Encode.urlParam(pr.orderId);
        model.put("detailsHref", detailsHref);

        // The template engine should have auto-escaping ON.
        // Avoid raw/unsafe blocks; disallow inline event handlers (onload, onclick).
        return views.render("payment-confirmation.html", model);
    }
}

// ---------- Example Template Fragment (payment-confirmation.html) ----------
// (Pseudocode template; auto-escape enabled by default)
//
// <h1>Payment Confirmation</h1>
// <dl>
//   <dt>Payment ID</dt><dd>{{ paymentId }}</dd>
//   <dt>Order ID</dt><dd>{{ orderId }}</dd>
//   <dt>Amount</dt><dd>{{ amount }} {{ currency }}</dd>
//   <dt>Status</dt><dd>{{ status }}</dd>
//   {% if note %}
//     <dt>Note</dt><dd>{{ note }}</dd>
//   {% endif %}
// </dl>
// <a href="{{ detailsHref }}">View details</a>
