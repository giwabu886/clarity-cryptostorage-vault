;; cryptographic-storage-node
;; Distributed ledger system for secure data preservation

;; System error codes for transaction failures
(define-constant ERR_VAULT_KEEPER_REQUIRED (err u300))
(define-constant ERR_DATA_ENTRY_NOT_FOUND (err u301))
(define-constant ERR_ENTRY_ID_CONFLICT (err u302))
(define-constant ERR_TEXT_PARAMETER_ERROR (err u303))
(define-constant ERR_NUMERIC_VALUE_ERROR (err u304))
(define-constant ERR_ACCESS_DENIED (err u305))
(define-constant ERR_OWNER_VERIFICATION_FAILED (err u306))
(define-constant ERR_LABEL_FORMAT_ERROR (err u307))
(define-constant ERR_AUTHORIZATION_REQUIRED (err u308))

;; Primary vault keeper with administrative privileges
(define-constant vault-keeper tx-sender)

;; Global counter for tracking total data entries
(define-data-var total-entries-count uint u0)

;; Permission mapping for data access control
(define-map viewer-permissions
  { entry-id: uint, viewer-address: principal }
  { has-access: bool }
)

;; Primary data storage structure
(define-map data-vault-entries
  { entry-id: uint }
  {
    title-text: (string-ascii 64),
    creator-address: principal,
    data-size: uint,
    creation-block: uint,
    description-text: (string-ascii 128),
    category-labels: (list 10 (string-ascii 32))
  }
)

;; Internal validation functions

;; Check if data entry exists in vault
(define-private (entry-exists-check (entry-id uint))
  (is-some (map-get? data-vault-entries { entry-id: entry-id }))
)

;; Validate creator ownership of entry
(define-private (validate-creator-ownership (entry-id uint) (creator principal))
  (match (map-get? data-vault-entries { entry-id: entry-id })
    entry-info (is-eq (get creator-address entry-info) creator)
    false
  )
)

;; Get data size from entry
(define-private (get-entry-data-size (entry-id uint))
  (default-to u0
    (get data-size
      (map-get? data-vault-entries { entry-id: entry-id })
    )
  )
)

;; Validate single category label format
(define-private (validate-single-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validate complete category label list
(define-private (validate-category-labels (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter validate-single-label labels)) (len labels))
  )
)

;; Public interface functions

;; Store new data entry in vault
(define-public (store-data-entry 
  (title-text (string-ascii 64))
  (data-size uint)
  (description-text (string-ascii 128))
  (category-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-entry-id (+ (var-get total-entries-count) u1))
    )
    ;; Input validation checks
    (asserts! (> (len title-text) u0) ERR_TEXT_PARAMETER_ERROR)
    (asserts! (< (len title-text) u65) ERR_TEXT_PARAMETER_ERROR)
    (asserts! (> data-size u0) ERR_NUMERIC_VALUE_ERROR)
    (asserts! (< data-size u1000000000) ERR_NUMERIC_VALUE_ERROR)
    (asserts! (> (len description-text) u0) ERR_TEXT_PARAMETER_ERROR)
    (asserts! (< (len description-text) u129) ERR_TEXT_PARAMETER_ERROR)
    (asserts! (validate-category-labels category-labels) ERR_LABEL_FORMAT_ERROR)

    ;; Create new entry in vault
    (map-insert data-vault-entries
      { entry-id: new-entry-id }
      {
        title-text: title-text,
        creator-address: tx-sender,
        data-size: data-size,
        creation-block: block-height,
        description-text: description-text,
        category-labels: category-labels
      }
    )

    ;; Set creator viewing permissions
    (map-insert viewer-permissions
      { entry-id: new-entry-id, viewer-address: tx-sender }
      { has-access: true }
    )

    ;; Update global counter
    (var-set total-entries-count new-entry-id)
    (ok new-entry-id)
  )
)

;; Modify existing data entry parameters
(define-public (modify-entry-data 
  (entry-id uint)
  (new-title-text (string-ascii 64))
  (new-data-size uint)
  (new-description-text (string-ascii 128))
  (new-category-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (current-entry (unwrap! (map-get? data-vault-entries { entry-id: entry-id }) ERR_DATA_ENTRY_NOT_FOUND))
    )
    ;; Security and validation checks
    (asserts! (entry-exists-check entry-id) ERR_DATA_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get creator-address current-entry) tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len new-title-text) u0) ERR_TEXT_PARAMETER_ERROR)
    (asserts! (< (len new-title-text) u65) ERR_TEXT_PARAMETER_ERROR)
    (asserts! (> new-data-size u0) ERR_NUMERIC_VALUE_ERROR)
    (asserts! (< new-data-size u1000000000) ERR_NUMERIC_VALUE_ERROR)
    (asserts! (> (len new-description-text) u0) ERR_TEXT_PARAMETER_ERROR)
    (asserts! (< (len new-description-text) u129) ERR_TEXT_PARAMETER_ERROR)
    (asserts! (validate-category-labels new-category-labels) ERR_LABEL_FORMAT_ERROR)

    ;; Update entry with new parameters
    (map-set data-vault-entries
      { entry-id: entry-id }
      (merge current-entry { 
        title-text: new-title-text, 
        data-size: new-data-size, 
        description-text: new-description-text, 
        category-labels: new-category-labels 
      })
    )
    (ok true)
  )
)

;; Grant viewing access to another user
(define-public (grant-viewer-access (entry-id uint) (new-viewer principal))
  (let
    (
      (entry-data (unwrap! (map-get? data-vault-entries { entry-id: entry-id }) ERR_DATA_ENTRY_NOT_FOUND))
    )
    ;; Authorization verification
    (asserts! (entry-exists-check entry-id) ERR_DATA_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get creator-address entry-data) tx-sender) ERR_ACCESS_DENIED)
    (ok true)
  )
)

;; Remove viewing access from user
(define-public (revoke-viewer-access (entry-id uint) (target-viewer principal))
  (let
    (
      (entry-data (unwrap! (map-get? data-vault-entries { entry-id: entry-id }) ERR_DATA_ENTRY_NOT_FOUND))
    )
    ;; Security validation
    (asserts! (entry-exists-check entry-id) ERR_DATA_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get creator-address entry-data) tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq target-viewer (get creator-address entry-data))) ERR_AUTHORIZATION_REQUIRED)

    ;; Update access permissions
    (map-set viewer-permissions
      { entry-id: entry-id, viewer-address: target-viewer }
      { has-access: false }
    )
    (ok true)
  )
)

;; Transfer ownership to new creator
(define-public (transfer-entry-ownership (entry-id uint) (new-creator principal))
  (let
    (
      (entry-data (unwrap! (map-get? data-vault-entries { entry-id: entry-id }) ERR_DATA_ENTRY_NOT_FOUND))
    )
    ;; Ownership verification
    (asserts! (entry-exists-check entry-id) ERR_DATA_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get creator-address entry-data) tx-sender) ERR_ACCESS_DENIED)

    ;; Update creator information
    (map-set data-vault-entries
      { entry-id: entry-id }
      (merge entry-data { creator-address: new-creator })
    )
    (ok true)
  )
)

;; Retrieve entry category labels
(define-public (get-entry-categories (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? data-vault-entries { entry-id: entry-id }) ERR_DATA_ENTRY_NOT_FOUND))
    )
    (ok (get category-labels entry-data))
  )
)

;; Get entry creator address
(define-public (get-entry-creator (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? data-vault-entries { entry-id: entry-id }) ERR_DATA_ENTRY_NOT_FOUND))
    )
    (ok (get creator-address entry-data))
  )
)

;; Get entry creation block
(define-public (get-entry-creation-block (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? data-vault-entries { entry-id: entry-id }) ERR_DATA_ENTRY_NOT_FOUND))
    )
    (ok (get creation-block entry-data))
  )
)

;; Get total number of entries in vault
(define-public (get-total-entries)
  (ok (var-get total-entries-count))
)

;; Retrieve entry data size
(define-public (get-entry-size (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? data-vault-entries { entry-id: entry-id }) ERR_DATA_ENTRY_NOT_FOUND))
    )
    (ok (get data-size entry-data))
  )
)

;; Get entry description text
(define-public (get-entry-description (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? data-vault-entries { entry-id: entry-id }) ERR_DATA_ENTRY_NOT_FOUND))
    )
    (ok (get description-text entry-data))
  )
)

;; Verify user viewing permissions
(define-public (check-viewer-permission (entry-id uint) (viewer-address principal))
  (let
    (
      (permission-data (unwrap! (map-get? viewer-permissions { entry-id: entry-id, viewer-address: viewer-address }) ERR_AUTHORIZATION_REQUIRED))
    )
    (ok (get has-access permission-data))
  )
)

