;; secured-data-constellation
;; Decentralized Information Management System

;; System Response Codes for Transaction Validation
(define-constant VAULT_UNAUTHORIZED_ACCESS (err u305))
(define-constant VAULT_RECORD_NOT_FOUND (err u301))  
(define-constant VAULT_DUPLICATE_ENTRY (err u302))
(define-constant VAULT_INVALID_METADATA (err u307))
(define-constant VAULT_PARAMETER_VIOLATION (err u303))
(define-constant VAULT_ACCESS_DENIED (err u308))
(define-constant VAULT_NUMERIC_ERROR (err u304))
(define-constant VAULT_OWNER_MISMATCH (err u306))
(define-constant VAULT_ADMIN_REQUIRED (err u300))

;; Protocol Administrator Identity
(define-constant protocol-administrator tx-sender)

;; Global Record Counter for Unique Identification
(define-data-var total-record-count uint u0)

;; Permission Matrix for Record Access Control
(define-map viewer-permissions
  { record-id: uint, viewer-identity: principal }
  { can-view: bool }
)

;; Primary Data Repository Structure
(define-map information-vault
  { record-id: uint }
  {
    title-string: (string-ascii 64),
    creator-identity: principal,
    data-size: uint,
    creation-timestamp: uint,
    description-text: (string-ascii 128),
    category-labels: (list 10 (string-ascii 32))
  }
)

;; Internal Verification Functions

;; Check if record exists in the vault
(define-private (does-record-exist (target-record-id uint))
  (is-some (map-get? information-vault { record-id: target-record-id }))
)

;; Validate creator ownership of record
(define-private (is-record-creator (target-record-id uint) (potential-creator principal))
  (match (map-get? information-vault { record-id: target-record-id })
    record-info (is-eq (get creator-identity record-info) potential-creator)
    false
  )
)

;; Retrieve record size information
(define-private (get-record-size (target-record-id uint))
  (default-to u0
    (get data-size
      (map-get? information-vault { record-id: target-record-id })
    )
  )
)

;; Single label validation helper
(define-private (is-label-valid (single-label (string-ascii 32)))
  (and 
    (> (len single-label) u0)
    (< (len single-label) u33)
  )
)

;; Complete label list validation
(define-private (validate-all-labels (label-list (list 10 (string-ascii 32))))
  (and
    (> (len label-list) u0)
    (<= (len label-list) u10)
    (is-eq (len (filter is-label-valid label-list)) (len label-list))
  )
)

;; Permission Management Functions

;; Allow viewer access to specific record
(define-public (enable-record-viewing (target-record-id uint) (authorized-viewer principal))
  (let
    (
      (record-info (unwrap! (map-get? information-vault { record-id: target-record-id }) VAULT_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist target-record-id) VAULT_RECORD_NOT_FOUND)
    (asserts! (is-eq (get creator-identity record-info) tx-sender) VAULT_UNAUTHORIZED_ACCESS)

    (ok true)
  )
)

;; Remove viewer access from specific record
(define-public (disable-record-viewing (target-record-id uint) (restricted-viewer principal))
  (let
    (
      (record-info (unwrap! (map-get? information-vault { record-id: target-record-id }) VAULT_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist target-record-id) VAULT_RECORD_NOT_FOUND)
    (asserts! (is-eq (get creator-identity record-info) tx-sender) VAULT_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq restricted-viewer (get creator-identity record-info))) VAULT_ACCESS_DENIED)

    ;; Revoke viewing permission
    (map-set viewer-permissions
      { record-id: target-record-id, viewer-identity: restricted-viewer }
      { can-view: false }
    )
    (ok true)
  )
)

;; Core Data Management Functions

;; Create new information record in vault
(define-public (store-information-record
  (title-string (string-ascii 64))
  (data-size uint)
  (description-text (string-ascii 128))
  (category-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-record-count) u1))
    )
    ;; Input validation checks
    (asserts! (> (len title-string) u0) VAULT_PARAMETER_VIOLATION)
    (asserts! (< (len title-string) u65) VAULT_PARAMETER_VIOLATION)
    (asserts! (> data-size u0) VAULT_NUMERIC_ERROR)
    (asserts! (< data-size u1000000000) VAULT_NUMERIC_ERROR)
    (asserts! (> (len description-text) u0) VAULT_PARAMETER_VIOLATION)
    (asserts! (< (len description-text) u129) VAULT_PARAMETER_VIOLATION)
    (asserts! (validate-all-labels category-labels) VAULT_INVALID_METADATA)

    ;; Store record in vault
    (map-insert information-vault
      { record-id: new-record-id }
      {
        title-string: title-string,
        creator-identity: tx-sender,
        data-size: data-size,
        creation-timestamp: block-height,
        description-text: description-text,
        category-labels: category-labels
      }
    )

    ;; Set creator permissions
    (map-insert viewer-permissions
      { record-id: new-record-id, viewer-identity: tx-sender }
      { can-view: true }
    )

    ;; Update record counter
    (var-set total-record-count new-record-id)
    (ok new-record-id)
  )
)

;; Update existing record parameters
(define-public (modify-record-details
  (target-record-id uint)
  (updated-title (string-ascii 64))
  (updated-size uint)
  (updated-description (string-ascii 128))
  (updated-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (current-record (unwrap! (map-get? information-vault { record-id: target-record-id }) VAULT_RECORD_NOT_FOUND))
    )
    ;; Authorization and validation
    (asserts! (does-record-exist target-record-id) VAULT_RECORD_NOT_FOUND)
    (asserts! (is-eq (get creator-identity current-record) tx-sender) VAULT_UNAUTHORIZED_ACCESS)
    (asserts! (> (len updated-title) u0) VAULT_PARAMETER_VIOLATION)
    (asserts! (< (len updated-title) u65) VAULT_PARAMETER_VIOLATION)
    (asserts! (> updated-size u0) VAULT_NUMERIC_ERROR)
    (asserts! (< updated-size u1000000000) VAULT_NUMERIC_ERROR)
    (asserts! (> (len updated-description) u0) VAULT_PARAMETER_VIOLATION)
    (asserts! (< (len updated-description) u129) VAULT_PARAMETER_VIOLATION)
    (asserts! (validate-all-labels updated-labels) VAULT_INVALID_METADATA)

    ;; Apply updates to record
    (map-set information-vault
      { record-id: target-record-id }
      (merge current-record {
        title-string: updated-title,
        data-size: updated-size,
        description-text: updated-description,
        category-labels: updated-labels
      })
    )
    (ok true)
  )
)

;; Transfer record ownership to new principal
(define-public (transfer-record-ownership (target-record-id uint) (new-owner principal))
  (let
    (
      (current-record (unwrap! (map-get? information-vault { record-id: target-record-id }) VAULT_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist target-record-id) VAULT_RECORD_NOT_FOUND)
    (asserts! (is-eq (get creator-identity current-record) tx-sender) VAULT_UNAUTHORIZED_ACCESS)

    ;; Update ownership record
    (map-set information-vault
      { record-id: target-record-id }
      (merge current-record { creator-identity: new-owner })
    )
    (ok true)
  )
)

;; Data Retrieval Functions

;; Get record category labels
(define-public (fetch-record-categories (target-record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? information-vault { record-id: target-record-id }) VAULT_RECORD_NOT_FOUND))
    )
    (ok (get category-labels record-info))
  )
)

;; Get record creator information
(define-public (fetch-record-creator (target-record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? information-vault { record-id: target-record-id }) VAULT_RECORD_NOT_FOUND))
    )
    (ok (get creator-identity record-info))
  )
)

;; Get record creation timestamp
(define-public (fetch-creation-time (target-record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? information-vault { record-id: target-record-id }) VAULT_RECORD_NOT_FOUND))
    )
    (ok (get creation-timestamp record-info))
  )
)

;; Get total number of records in vault
(define-public (get-vault-statistics)
  (ok (var-get total-record-count))
)

;; Get record data size
(define-public (fetch-record-size (target-record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? information-vault { record-id: target-record-id }) VAULT_RECORD_NOT_FOUND))
    )
    (ok (get data-size record-info))
  )
)

;; Get record description
(define-public (fetch-record-description (target-record-id uint))
  (let
    (
      (record-info (unwrap! (map-get? information-vault { record-id: target-record-id }) VAULT_RECORD_NOT_FOUND))
    )
    (ok (get description-text record-info))
  )
)

;; Verify viewer permissions for record access
(define-public (check-viewing-rights (target-record-id uint) (viewer-identity principal))
  (let
    (
      (permission-data (unwrap! (map-get? viewer-permissions { record-id: target-record-id, viewer-identity: viewer-identity }) VAULT_ACCESS_DENIED))
    )
    (ok (get can-view permission-data))
  )
)

