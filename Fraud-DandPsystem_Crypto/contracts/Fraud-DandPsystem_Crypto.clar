;; Fraud Detection and Prevention System for Crypto Transactions
;; Version: 1.0 - Alternative approach without block height dependency

;; Contract constants
(define-constant CONTRACT-OWNER tx-sender)
(define-constant ERR-UNAUTHORIZED (err u401))
(define-constant ERR-TRANSACTION-BLOCKED (err u402))
(define-constant ERR-INVALID-AMOUNT (err u403))
(define-constant ERR-VELOCITY-EXCEEDED (err u404))
(define-constant ERR-SUSPICIOUS-PATTERN (err u405))
(define-constant ERR-BLACKLISTED (err u406))
(define-constant ERR-INSUFFICIENT-REPUTATION (err u407))
(define-constant ERR-ALREADY-EXISTS (err u408))
(define-constant ERR-NOT-FOUND (err u409))

;; Maximum allowed transaction amounts
(define-constant MAX-SINGLE-TRANSACTION u1000000) ;; 1M STX
(define-constant MAX-DAILY-VELOCITY u5000000)     ;; 5M STX per day
(define-constant MIN-REPUTATION-SCORE u50)        ;; Minimum reputation for large transactions

;; Data structures
(define-map user-profiles
  { address: principal }
  {
    total-transactions: uint,
    total-volume: uint,
    reputation-score: uint,
    risk-level: (string-ascii 10),
    last-transaction-id: uint,
    is-verified: bool,
    join-date: uint
  }
)

(define-map transaction-history
  { tx-id: uint }
  {
    sender: principal,
    recipient: principal,
    amount: uint,
    timestamp: uint,
    status: (string-ascii 10),
    risk-score: uint,
    flags: (list 10 (string-ascii 20))
  }
)

(define-map daily-velocity
  { address: principal, day-key: uint }
  {
    transaction-count: uint,
    total-amount: uint,
    first-tx-time: uint,
    last-tx-time: uint
  }
)

(define-map blacklisted-addresses
  { address: principal }
  {
    reason: (string-ascii 100),
    added-by: principal,
    timestamp: uint
  }
)

(define-map whitelisted-addresses
  { address: principal }
  {
    added-by: principal,
    timestamp: uint,
    trust-level: uint
  }
)

(define-map suspicious-patterns
  { pattern-id: uint }
  {
    description: (string-ascii 100),
    weight: uint,
    is-active: bool
  }
)

;; Global variables
(define-data-var next-transaction-id uint u1)
(define-data-var next-pattern-id uint u1)
(define-data-var total-blocked-transactions uint u0)
(define-data-var total-flagged-amount uint u0)

;; Helper functions
(define-private (get-day-key (timestamp uint))
  (/ timestamp u86400) ;; Convert to days since epoch
)

(define-private (calculate-risk-score (sender principal) (recipient principal) (amount uint))
  (let (
    (sender-profile (default-to 
      { total-transactions: u0, total-volume: u0, reputation-score: u0, 
        risk-level: "unknown", last-transaction-id: u0, is-verified: false, join-date: u0 }
      (map-get? user-profiles { address: sender })))
    (recipient-profile (default-to 
      { total-transactions: u0, total-volume: u0, reputation-score: u0, 
        risk-level: "unknown", last-transaction-id: u0, is-verified: false, join-date: u0 }
      (map-get? user-profiles { address: recipient })))
    (base-risk u10)
  )
  (+ base-risk
     (if (> amount u100000) u30 u0)  ;; High amount risk
     (if (< (get reputation-score sender-profile) u30) u25 u0)  ;; Low sender reputation
     (if (< (get reputation-score recipient-profile) u30) u15 u0)  ;; Low recipient reputation
     (if (is-eq (get risk-level sender-profile) "high") u40 u0)  ;; High-risk sender
     (if (< (get total-transactions sender-profile) u5) u20 u0)  ;; New account risk
  ))
)

(define-private (check-velocity-limits (address principal) (amount uint) (timestamp uint))
  (let (
    (day-key (get-day-key timestamp))
    (current-velocity (default-to 
      { transaction-count: u0, total-amount: u0, first-tx-time: u0, last-tx-time: u0 }
      (map-get? daily-velocity { address: address, day-key: day-key })))
  )
  (<= (+ (get total-amount current-velocity) amount) MAX-DAILY-VELOCITY))
)

(define-private (detect-suspicious-patterns (sender principal) (recipient principal) (amount uint))
  (let (
    (sender-profile (map-get? user-profiles { address: sender }))
    (flags (list))
  )
  ;; Round amount pattern (potential money laundering)
  (if (is-eq (mod amount u1000) u0)
    (unwrap-panic (as-max-len? (append flags "round-amount") u10))
    flags)
  ))

;; Public functions

;; Initialize user profile
(define-public (create-user-profile (address principal))
  (let (
    (existing-profile (map-get? user-profiles { address: address }))
    (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
  )
  (if (is-some existing-profile)
    ERR-ALREADY-EXISTS
    (begin
      (map-set user-profiles
        { address: address }
        {
          total-transactions: u0,
          total-volume: u0,
          reputation-score: u50, ;; Starting reputation
          risk-level: "low",
          last-transaction-id: u0,
          is-verified: false,
          join-date: current-time
        }
      )
      (ok true)
    )
  ))
)

;; Main fraud detection function
(define-public (validate-transaction (sender principal) (recipient principal) (amount uint))
  (let (
    (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
    (tx-id (var-get next-transaction-id))
    (risk-score (calculate-risk-score sender recipient amount))
    (velocity-ok (check-velocity-limits sender amount current-time))
    (sender-blacklisted (is-some (map-get? blacklisted-addresses { address: sender })))
    (recipient-blacklisted (is-some (map-get? blacklisted-addresses { address: recipient })))
    (suspicious-flags (detect-suspicious-patterns sender recipient amount))
    (sender-profile (map-get? user-profiles { address: sender }))
  )
  
  ;; Check basic validations
  (if (or sender-blacklisted recipient-blacklisted)
    ERR-BLACKLISTED
    (if (> amount MAX-SINGLE-TRANSACTION)
      ERR-INVALID-AMOUNT
      (if (not velocity-ok)
        ERR-VELOCITY-EXCEEDED
        (if (and (> amount u500000) 
                 (is-some sender-profile)
                 (< (get reputation-score (unwrap-panic sender-profile)) MIN-REPUTATION-SCORE))
          ERR-INSUFFICIENT-REPUTATION
          (if (> risk-score u75)
            ERR-SUSPICIOUS-PATTERN
            (begin
              ;; Record transaction
              (map-set transaction-history
                { tx-id: tx-id }
                {
                  sender: sender,
                  recipient: recipient,
                  amount: amount,
                  timestamp: current-time,
                  status: (if (> risk-score u50) "flagged" "approved"),
                  risk-score: risk-score,
                  flags: suspicious-flags
                }
              )
              
              ;; Update velocity tracking
              (update-velocity-tracking sender amount current-time)
              
              ;; Update user profiles
              (update-user-profile-after-transaction sender amount risk-score)
              (update-user-profile-after-transaction recipient amount u0)
              
              ;; Increment transaction ID
              (var-set next-transaction-id (+ tx-id u1))
              
              (ok { transaction-id: tx-id, risk-score: risk-score, status: "approved" })
            )
          )
        )
      )
    )
  ))
)

;; Update velocity tracking
(define-private (update-velocity-tracking (address principal) (amount uint) (timestamp uint))
  (let (
    (day-key (get-day-key timestamp))
    (current-velocity (default-to 
      { transaction-count: u0, total-amount: u0, first-tx-time: timestamp, last-tx-time: timestamp }
      (map-get? daily-velocity { address: address, day-key: day-key })))
  )
  (map-set daily-velocity
    { address: address, day-key: day-key }
    {
      transaction-count: (+ (get transaction-count current-velocity) u1),
      total-amount: (+ (get total-amount current-velocity) amount),
      first-tx-time: (if (is-eq (get transaction-count current-velocity) u0) 
                       timestamp 
                       (get first-tx-time current-velocity)),
      last-tx-time: timestamp
    }
  ))
)

;; Update user profile after transaction
(define-private (update-user-profile-after-transaction (address principal) (amount uint) (risk-score uint))
  (let (
    (current-profile (default-to 
      { total-transactions: u0, total-volume: u0, reputation-score: u50, 
        risk-level: "low", last-transaction-id: u0, is-verified: false, join-date: u0 }
      (map-get? user-profiles { address: address })))
    (new-total-transactions (+ (get total-transactions current-profile) u1))
    (new-total-volume (+ (get total-volume current-profile) amount))
    (reputation-change (if (< risk-score u30) u2 (if (> risk-score u70) (- u0 u1) u0)))
    (new-reputation (+ (get reputation-score current-profile) reputation-change))
  )
  (map-set user-profiles
    { address: address }
    (merge current-profile {
      total-transactions: new-total-transactions,
      total-volume: new-total-volume,
      reputation-score: (if (> new-reputation u100) u100 new-reputation),
      risk-level: (if (> risk-score u70) "high" (if (> risk-score u40) "medium" "low")),
      last-transaction-id: (var-get next-transaction-id)
    })
  ))
)

;; Admin functions
(define-public (add-to-blacklist (address principal) (reason (string-ascii 100)))
  (if (is-eq tx-sender CONTRACT-OWNER)
    (let (
      (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
    )
    (map-set blacklisted-addresses
      { address: address }
      {
        reason: reason,
        added-by: tx-sender,
        timestamp: current-time
      }
    )
    (ok true))
    ERR-UNAUTHORIZED
  )
)

(define-public (remove-from-blacklist (address principal))
  (if (is-eq tx-sender CONTRACT-OWNER)
    (begin
      (map-delete blacklisted-addresses { address: address })
      (ok true)
    )
    ERR-UNAUTHORIZED
  )
)

(define-public (add-to-whitelist (address principal) (trust-level uint))
  (if (is-eq tx-sender CONTRACT-OWNER)
    (let (
      (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
    )
    (map-set whitelisted-addresses
      { address: address }
      {
        added-by: tx-sender,
        timestamp: current-time,
        trust-level: trust-level
      }
    )
    (ok true))
    ERR-UNAUTHORIZED
  )
)

(define-public (verify-user (address principal))
  (if (is-eq tx-sender CONTRACT-OWNER)
    (let (
      (current-profile (map-get? user-profiles { address: address }))
    )
    (if (is-some current-profile)
      (begin
        (map-set user-profiles
          { address: address }
          (merge (unwrap-panic current-profile) { is-verified: true })
        )
        (ok true)
      )
      ERR-NOT-FOUND
    ))
    ERR-UNAUTHORIZED
  )
)

;; Read-only functions
(define-read-only (get-user-profile (address principal))
  (map-get? user-profiles { address: address })
)

(define-read-only (get-transaction-details (tx-id uint))
  (map-get? transaction-history { tx-id: tx-id })
)

(define-read-only (get-daily-velocity (address principal) (day-key uint))
  (map-get? daily-velocity { address: address, day-key: day-key })
)

(define-read-only (is-blacklisted (address principal))
  (is-some (map-get? blacklisted-addresses { address: address }))
)

(define-read-only (is-whitelisted (address principal))
  (is-some (map-get? whitelisted-addresses { address: address }))
)

(define-read-only (get-fraud-statistics)
  {
    total-transactions: (var-get next-transaction-id),
    total-blocked: (var-get total-blocked-transactions),
    total-flagged-amount: (var-get total-flagged-amount)
  }
)

;; Calculate current risk assessment for an address
(define-read-only (assess-current-risk (address principal))
  (let (
    (profile (map-get? user-profiles { address: address }))
    (is-blacklisted (is-some (map-get? blacklisted-addresses { address: address })))
    (current-time (unwrap-panic (get-stacks-block-info? time (- stacks-block-height u1))))
    (day-key (get-day-key current-time))
    (daily-vel (map-get? daily-velocity { address: address, day-key: day-key }))
  )
  {
    profile: profile,
    blacklisted: is-blacklisted,
    daily-velocity: daily-vel,
    overall-risk: (if is-blacklisted "critical" 
                    (if (is-some profile) 
                      (get risk-level (unwrap-panic profile)) 
                      "unknown"))
  }
  )
)