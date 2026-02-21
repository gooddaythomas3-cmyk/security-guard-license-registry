;; title: security_guard_license_registry
;; version: 1.0.0
;; summary: Smart contract for Security Guard License Registry

;; Error codes
(define-constant ERR-NOT-FOUND u404)
(define-constant ERR-UNAUTHORIZED u401)
(define-constant ERR-ALREADY-EXISTS u409)
(define-constant ERR-INVALID-STATUS u400)
(define-constant ERR-EXPIRED u410)

;; Data structures
(define-map licenses
  { guard-id: principal }
  {
    name: (string-ascii 100),
    license-number: (string-ascii 50),
    status: (string-ascii 20),
    issued-at: uint,
    expires-at: uint,
    issuer: principal
  }
)

(define-map license-renewals
  { guard-id: principal }
  {
    last-renewed-at: uint,
    renewal-count: uint
  }
)

(define-data-var total-licenses uint u0)
(define-data-var admin principal tx-sender)

;; Register a new security guard license
(define-public (register-license (guard-id principal) (name (string-ascii 100)) (license-number (string-ascii 50)) (duration-blocks uint))
  (let ((expires-at (+ burn-block-height duration-blocks)))
    (if (is-some (map-get? licenses { guard-id: guard-id }))
      (err ERR-ALREADY-EXISTS)
      (begin
        (map-set licenses
          { guard-id: guard-id }
          {
            name: name,
            license-number: license-number,
            status: "active",
            issued-at: burn-block-height,
            expires-at: expires-at,
            issuer: tx-sender
          }
        )
        (map-set license-renewals
          { guard-id: guard-id }
          {
            last-renewed-at: burn-block-height,
            renewal-count: u0
          }
        )
        (var-set total-licenses (+ (var-get total-licenses) u1))
        (ok true)
      )
    )
  )
)

;; Renew an existing license
(define-public (renew-license (guard-id principal) (duration-blocks uint))
  (match (map-get? licenses { guard-id: guard-id })
    license
      (if (>= burn-block-height (get expires-at license))
        (err ERR-EXPIRED)
        (let ((new-expiry (+ burn-block-height duration-blocks)))
          (map-set licenses
            { guard-id: guard-id }
            (merge license { expires-at: new-expiry, status: "active" })
          )
          (match (map-get? license-renewals { guard-id: guard-id })
            renewal
              (map-set license-renewals
                { guard-id: guard-id }
                { last-renewed-at: burn-block-height, renewal-count: (+ (get renewal-count renewal) u1) }
              )
            (map-set license-renewals
              { guard-id: guard-id }
              { last-renewed-at: burn-block-height, renewal-count: u1 }
            )
          )
          (ok true)
        )
      )
    (err ERR-NOT-FOUND)
  )
)

;; Revoke a license
(define-public (revoke-license (guard-id principal))
  (if (not (is-eq tx-sender (var-get admin)))
    (err ERR-UNAUTHORIZED)
    (match (map-get? licenses { guard-id: guard-id })
      license
        (begin
          (map-set licenses
            { guard-id: guard-id }
            (merge license { status: "revoked" })
          )
          (ok true)
        )
      (err ERR-NOT-FOUND)
    )
  )
)

;; Query: Get license details
(define-read-only (get-license (guard-id principal))
  (map-get? licenses { guard-id: guard-id })
)

;; Query: Check if license is active
(define-read-only (is-license-active (guard-id principal))
  (match (map-get? licenses { guard-id: guard-id })
    license
      (and
        (is-eq (get status license) "active")
        (< burn-block-height (get expires-at license))
      )
    false
  )
)

;; Query: Get total registered licenses
(define-read-only (get-total-licenses)
  (ok (var-get total-licenses))
)
