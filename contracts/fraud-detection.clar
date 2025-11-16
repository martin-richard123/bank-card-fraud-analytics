
(define-constant err-unauthorized (err u1))
(define-constant err-invalid-transaction (err u2))
(define-constant err-card-not-found (err u3))

(define-data-var transaction-counter uint u0)
(define-data-var alert-counter uint u0)
(define-data-var card-counter uint u0)

(define-map card-profiles
  { card-id: uint }
  {
    owner: principal,
    risk-score: uint,
    is-flagged: bool,
    transaction-count: uint,
    last-transaction: uint
  }
)

(define-map transactions
  { transaction-id: uint }
  {
    card-id: uint,
    amount: uint,
    location-code: (string-ascii 64),
    timestamp: uint,
    is-suspicious: bool,
    merchant-category: (string-ascii 32)
  }
)

(define-map pattern-analysis
  { card-id: uint, pattern-id: uint }
  {
    pattern-type: (string-ascii 64),
    detection-confidence: uint,
    recorded-at: uint
  }
)

(define-map fraud-alerts
  { alert-id: uint }
  {
    card-id: uint,
    alert-type: (string-ascii 64),
    risk-level: (string-ascii 32),
    created-at: uint,
    resolved: bool
  }
)

(define-map transaction-rules
  { rule-id: uint }
  {
    rule-name: (string-ascii 128),
    threshold-value: uint,
    is-active: bool
  }
)

(define-public (register-card (owner principal))
  (let
    (
      (new-id (+ (var-get card-counter) u1))
    )
    (map-set card-profiles
      { card-id: new-id }
      {
        owner: owner,
        risk-score: u0,
        is-flagged: false,
        transaction-count: u0,
        last-transaction: u0
      }
    )
    (var-set card-counter new-id)
    (ok new-id)
  )
)

(define-public (record-transaction (card-id uint) (amount uint) (location (string-ascii 64)) (merchant-category (string-ascii 32)))
  (let
    (
      (card (map-get? card-profiles { card-id: card-id }))
      (new-tx-id (+ (var-get transaction-counter) u1))
    )
    (match card
      card-data
        (begin
          (map-set transactions
            { transaction-id: new-tx-id }
            {
              card-id: card-id,
              amount: amount,
              location-code: location,
              timestamp: u0,
              is-suspicious: false,
              merchant-category: merchant-category
            }
          )
          (map-set card-profiles
            { card-id: card-id }
            (merge card-data
              {
                transaction-count: (+ (get transaction-count card-data) u1),
                last-transaction: u0
              }
            )
          )
          (var-set transaction-counter new-tx-id)
          (ok new-tx-id)
        )
      err-invalid-transaction
    )
  )
)

(define-public (flag-suspicious-transaction (transaction-id uint) (confidence uint))
  (let ((transaction (map-get? transactions { transaction-id: transaction-id })))
    (match transaction
      tx-data
        (begin
          (map-set transactions
            { transaction-id: transaction-id }
            (merge tx-data { is-suspicious: true })
          )
          (ok true)
        )
      err-invalid-transaction
    )
  )
)

(define-public (record-pattern (card-id uint) (pattern-id uint) (pattern-type (string-ascii 64)) (confidence uint))
  (let ((card (map-get? card-profiles { card-id: card-id })))
    (match card
      card-data
        (begin
          (map-set pattern-analysis
            { card-id: card-id, pattern-id: pattern-id }
            {
              pattern-type: pattern-type,
              detection-confidence: confidence,
              recorded-at: u0
            }
          )
          (ok true)
        )
      err-card-not-found
    )
  )
)

(define-public (create-fraud-alert (card-id uint) (alert-type (string-ascii 64)) (risk-level (string-ascii 32)))
  (let
    (
      (card (map-get? card-profiles { card-id: card-id }))
      (new-alert-id (+ (var-get alert-counter) u1))
    )
    (match card
      card-data
        (begin
          (map-set fraud-alerts
            { alert-id: new-alert-id }
            {
              card-id: card-id,
              alert-type: alert-type,
              risk-level: risk-level,
              created-at: u0,
              resolved: false
            }
          )
          (var-set alert-counter new-alert-id)
          (ok new-alert-id)
        )
      err-card-not-found
    )
  )
)

(define-public (update-risk-score (card-id uint) (new-score uint))
  (let ((card (map-get? card-profiles { card-id: card-id })))
    (match card
      card-data
        (begin
          (map-set card-profiles
            { card-id: card-id }
            (merge card-data { risk-score: new-score })
          )
          (ok true)
        )
      err-card-not-found
    )
  )
)

(define-public (flag-card (card-id uint))
  (let ((card (map-get? card-profiles { card-id: card-id })))
    (match card
      card-data
        (begin
          (map-set card-profiles
            { card-id: card-id }
            (merge card-data { is-flagged: true })
          )
          (ok true)
        )
      err-card-not-found
    )
  )
)

(define-public (resolve-alert (alert-id uint))
  (let ((alert (map-get? fraud-alerts { alert-id: alert-id })))
    (match alert
      alert-data
        (begin
          (map-set fraud-alerts
            { alert-id: alert-id }
            (merge alert-data { resolved: true })
          )
          (ok true)
        )
      err-invalid-transaction
    )
  )
)

(define-read-only (get-card-profile (card-id uint))
  (map-get? card-profiles { card-id: card-id })
)

(define-read-only (get-transaction-info (transaction-id uint))
  (map-get? transactions { transaction-id: transaction-id })
)

(define-read-only (get-pattern-info (card-id uint) (pattern-id uint))
  (map-get? pattern-analysis { card-id: card-id, pattern-id: pattern-id })
)

(define-read-only (get-fraud-alert (alert-id uint))
  (map-get? fraud-alerts { alert-id: alert-id })
)

(define-read-only (get-total-transactions)
  (var-get transaction-counter)
)

(define-read-only (get-total-alerts)
  (var-get alert-counter)
)

