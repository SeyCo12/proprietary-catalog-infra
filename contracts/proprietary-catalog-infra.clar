;; proprietary-catalog-infrastructure


;; ========================================
;; SYSTEM ERROR CONSTANTS
;; ========================================
(define-constant ERROR_NOT_FOUND (err u301))
(define-constant ERROR_ALREADY_EXISTS (err u302))
(define-constant ERROR_INVALID_STRING (err u303))
(define-constant ERROR_INVALID_INPUT (err u304))
(define-constant ERROR_ACCESS_DENIED (err u305))
(define-constant ERROR_INVALID_LOCATION (err u306))
(define-constant ERROR_FORBIDDEN (err u307))
(define-constant ERROR_NO_PERMISSION (err u308))
(define-constant ERROR_BAD_TOKEN (err u309))
(define-constant ERROR_BAD_PRINCIPAL (err u310))
(define-constant ERROR_SUBSCRIPTION_EXISTS (err u311))
(define-constant ERROR_NO_SUBSCRIPTION (err u312))

;; ========================================
;; SYSTEM ADMINISTRATOR ADDRESS
;; ========================================
(define-constant ADMIN_ADDRESS tx-sender)

;; ========================================
;; DATA LAYER ARCHITECTURE
;; ========================================

;; Asset monitoring subscription registry
(define-map subscription-records
  { subscriber-addr: principal, asset-ref: uint }
  {
    subscribed-at: uint,
    last-modified: uint
  }
)

;; Access control authorization matrix
(define-map access-control-matrix
  { asset-ref: uint, requester-addr: principal }
  { 
    is-authorized: bool,
    granted-by: principal,
    granted-at-block: uint
  }
)

;; Primary holdings database with complete asset profiles
(define-map holdings-database
  { asset-ref: uint }
  {
    asset-label: (string-ascii 64),
    owner-addr: principal,
    quantity-amount: uint,
    registered-at-block: uint,
    location-code: (string-ascii 32),
    descriptor-info: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; ========================================
;; COUNTER VARIABLE
;; ========================================
(define-data-var holdings-counter uint u0)


;; ========================================
;; ASSET REGISTRATION HANDLER
;; ========================================

;; Register new asset with full validation
(define-public (register-new-asset (label (string-ascii 64)) (quantity uint) (location (string-ascii 32)) 
                                   (descriptor (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-asset-ref (+ (var-get holdings-counter) u1))
    )
    (asserts! (> (len label) u0) ERROR_INVALID_STRING)
    (asserts! (< (len label) u65) ERROR_INVALID_STRING)
    (asserts! (> (len descriptor) u0) ERROR_INVALID_STRING)
    (asserts! (< (len descriptor) u129) ERROR_INVALID_STRING)
    (asserts! (> quantity u0) ERROR_INVALID_INPUT)
    (asserts! (< quantity u1000000000) ERROR_INVALID_INPUT)
    (asserts! (> (len location) u0) ERROR_INVALID_LOCATION)
    (asserts! (< (len location) u33) ERROR_INVALID_LOCATION)
    (asserts! (validate-tag-collection tags) ERROR_INVALID_STRING)

    (map-insert holdings-database
      { asset-ref: next-asset-ref }
      {
        asset-label: label,
        owner-addr: tx-sender,
        quantity-amount: quantity,
        registered-at-block: block-height,
        location-code: location,
        descriptor-info: descriptor,
        category-tags: tags
      }
    )

    (map-insert access-control-matrix
      { asset-ref: next-asset-ref, requester-addr: tx-sender }
      { 
        is-authorized: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (var-set holdings-counter next-asset-ref)
    (ok next-asset-ref)
  )
)

;; ========================================
;; ASSET MODIFICATION HANDLERS
;; ========================================

;; Modify existing asset profile
(define-public (modify-asset-profile (asset-ref uint) (new-label (string-ascii 64)) (new-quantity uint) 
                                      (new-location (string-ascii 32)) (new-descriptor (string-ascii 128)) 
                                      (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (asset-data (unwrap! (map-get? holdings-database { asset-ref: asset-ref }) ERROR_NOT_FOUND))
    )
    (asserts! (does-asset-exist asset-ref) ERROR_NOT_FOUND)
    (asserts! (is-eq (get owner-addr asset-data) tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (> (len new-label) u0) ERROR_INVALID_STRING)
    (asserts! (< (len new-label) u65) ERROR_INVALID_STRING)
    (asserts! (> (len new-descriptor) u0) ERROR_INVALID_STRING)
    (asserts! (< (len new-descriptor) u129) ERROR_INVALID_STRING)
    (asserts! (> new-quantity u0) ERROR_INVALID_INPUT)
    (asserts! (< new-quantity u1000000000) ERROR_INVALID_INPUT)
    (asserts! (> (len new-location) u0) ERROR_INVALID_LOCATION)
    (asserts! (< (len new-location) u33) ERROR_INVALID_LOCATION)
    (asserts! (validate-tag-collection new-tags) ERROR_INVALID_STRING)

    (map-set holdings-database
      { asset-ref: asset-ref }
      (merge asset-data { 
        asset-label: new-label, 
        quantity-amount: new-quantity, 
        location-code: new-location, 
        descriptor-info: new-descriptor, 
        category-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; SECURITY VERIFICATION HANDLERS
;; ========================================

;; Process advanced authentication verification
(define-public (process-auth-verification (asset-ref uint) (verification-token uint) (action-type (string-ascii 32)))
  (let
    (
      (asset-data (unwrap! (map-get? holdings-database { asset-ref: asset-ref }) ERROR_NOT_FOUND))
      (auth-data (unwrap! (map-get? access-control-matrix { asset-ref: asset-ref, requester-addr: tx-sender }) ERROR_NO_PERMISSION))
      (verification-hash (+ asset-ref block-height (get quantity-amount asset-data)))
    )
    (asserts! (does-asset-exist asset-ref) ERROR_NOT_FOUND)
    (asserts! (check-access-rights asset-ref tx-sender) ERROR_NO_PERMISSION)
    (asserts! (> (len action-type) u0) ERROR_INVALID_STRING)
    (asserts! (< (len action-type) u33) ERROR_INVALID_STRING)
    (asserts! (> verification-token u0) ERROR_BAD_TOKEN)
    (asserts! (is-eq (mod verification-hash u1000) (mod verification-token u1000)) ERROR_BAD_TOKEN)

    (map-set access-control-matrix
      { asset-ref: asset-ref, requester-addr: tx-sender }
      (merge auth-data { granted-at-block: block-height })
    )

    (ok verification-hash)
  )
)

;; ========================================
;; ACTIVITY LOGGING HANDLERS
;; ========================================

;; Record activity log entry
(define-public (record-activity-log (asset-ref uint) (activity-type (string-ascii 32)) (activity-details (string-ascii 96)))
  (let
    (
      (asset-data (unwrap! (map-get? holdings-database { asset-ref: asset-ref }) ERROR_NOT_FOUND))
    )
    (asserts! (does-asset-exist asset-ref) ERROR_NOT_FOUND)
    (asserts! (check-access-rights asset-ref tx-sender) ERROR_NO_PERMISSION)
    (asserts! (> (len activity-type) u0) ERROR_INVALID_STRING)
    (asserts! (< (len activity-type) u33) ERROR_INVALID_STRING)
    (asserts! (> (len activity-details) u0) ERROR_INVALID_STRING)
    (asserts! (< (len activity-details) u97) ERROR_INVALID_STRING)

    (map-set access-control-matrix
      { asset-ref: asset-ref, requester-addr: tx-sender }
      { 
        is-authorized: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (ok block-height)
  )
)

;; ========================================
;; DATA VALIDATION HANDLERS
;; ========================================

;; Execute comprehensive data validation
(define-public (execute-data-validation (asset-ref uint))
  (let
    (
      (asset-data (unwrap! (map-get? holdings-database { asset-ref: asset-ref }) ERROR_NOT_FOUND))
      (owner-auth (map-get? access-control-matrix { asset-ref: asset-ref, requester-addr: (get owner-addr asset-data) }))
    )
    (asserts! (does-asset-exist asset-ref) ERROR_NOT_FOUND)
    (asserts! (verify-ownership asset-ref tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (is-some owner-auth) ERROR_NO_PERMISSION)
    (asserts! (and (> (len (get asset-label asset-data)) u0) (< (len (get asset-label asset-data)) u65)) ERROR_INVALID_STRING)
    (asserts! (and (> (get quantity-amount asset-data) u0) (< (get quantity-amount asset-data) u1000000000)) ERROR_INVALID_INPUT)
    (asserts! (and (> (len (get location-code asset-data)) u0) (< (len (get location-code asset-data)) u33)) ERROR_INVALID_LOCATION)
    (asserts! (and (> (len (get descriptor-info asset-data)) u0) (< (len (get descriptor-info asset-data)) u129)) ERROR_INVALID_STRING)
    (asserts! (validate-tag-collection (get category-tags asset-data)) ERROR_INVALID_STRING)

    (ok true)
  )
)

;; ========================================
;; ADMINISTRATIVE OVERRIDE HANDLERS
;; ========================================

;; Process administrative ownership override
(define-public (process-admin-override (asset-ref uint) (new-owner-addr principal) (override-reason (string-ascii 64)))
  (let
    (
      (asset-data (unwrap! (map-get? holdings-database { asset-ref: asset-ref }) ERROR_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender ADMIN_ADDRESS) ERROR_ACCESS_DENIED)
    (asserts! (does-asset-exist asset-ref) ERROR_NOT_FOUND)
    (asserts! (is-valid-principal new-owner-addr) ERROR_BAD_PRINCIPAL)
    (asserts! (> (len override-reason) u0) ERROR_INVALID_STRING)
    (asserts! (< (len override-reason) u65) ERROR_INVALID_STRING)
    (asserts! (not (is-eq new-owner-addr (get owner-addr asset-data))) ERROR_BAD_TOKEN)

    (map-set holdings-database
      { asset-ref: asset-ref }
      (merge asset-data { owner-addr: new-owner-addr })
    )

    (map-set access-control-matrix
      { asset-ref: asset-ref, requester-addr: new-owner-addr }
      {
        is-authorized: true,
        granted-by: ADMIN_ADDRESS,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; AUTHORIZATION MANAGEMENT HANDLERS
;; ========================================

;; Grant access authorization to principal
(define-public (grant-access-authorization (asset-ref uint) (requester-addr principal))
  (let
    (
      (asset-data (unwrap! (map-get? holdings-database { asset-ref: asset-ref }) ERROR_NOT_FOUND))
    )
    (asserts! (does-asset-exist asset-ref) ERROR_NOT_FOUND)
    (asserts! (verify-ownership asset-ref tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (not (is-eq requester-addr tx-sender)) ERROR_BAD_TOKEN)

    (map-set access-control-matrix
      { asset-ref: asset-ref, requester-addr: requester-addr }
      { 
        is-authorized: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Revoke access authorization from principal
(define-public (revoke-access-authorization (asset-ref uint) (requester-addr principal))
  (let
    (
      (asset-data (unwrap! (map-get? holdings-database { asset-ref: asset-ref }) ERROR_NOT_FOUND))
      (auth-data (unwrap! (map-get? access-control-matrix { asset-ref: asset-ref, requester-addr: requester-addr }) ERROR_ACCESS_DENIED))
    )
    (asserts! (does-asset-exist asset-ref) ERROR_NOT_FOUND)
    (asserts! (verify-ownership asset-ref tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (not (is-eq requester-addr tx-sender)) ERROR_BAD_TOKEN)

    (map-delete access-control-matrix { asset-ref: asset-ref, requester-addr: requester-addr })

    (if (is-subscribed asset-ref requester-addr)
      (map-delete subscription-records { subscriber-addr: requester-addr, asset-ref: asset-ref })
      true
    )
    (ok true)
  )
)

;; ========================================
;; INTERNAL HELPER FUNCTIONS
;; ========================================

;; Verify single tag meets length constraints
(define-private (validate-single-tag (tag-item (string-ascii 32)))
  (and 
    (> (len tag-item) u0)
    (< (len tag-item) u33)
  )
)

;; Verify complete tag collection structure
(define-private (validate-tag-collection (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter validate-single-tag tag-list)) (len tag-list))
  )
)

;; Check if asset reference exists in database
(define-private (does-asset-exist (asset-ref uint))
  (is-some (map-get? holdings-database { asset-ref: asset-ref }))
)

;; Verify principal is asset owner
(define-private (verify-ownership (asset-ref uint) (addr-to-verify principal))
  (match (map-get? holdings-database { asset-ref: asset-ref })
    asset-data (is-eq (get owner-addr asset-data) addr-to-verify)
    false
  )
)

;; Ensure principal is not zero address
(define-private (is-valid-principal (target-addr principal))
  (not (is-eq target-addr 'ST000000000000000000002AMW42H))
)

;; Check if principal has access authorization
(define-private (check-access-rights (asset-ref uint) (requester-addr principal))
  (match (map-get? access-control-matrix { asset-ref: asset-ref, requester-addr: requester-addr })
    auth-data (get is-authorized auth-data)
    false
  )
)

;; Verify subscription status for principal
(define-private (is-subscribed (asset-ref uint) (subscriber-addr principal))
  (is-some (map-get? subscription-records { subscriber-addr: subscriber-addr, asset-ref: asset-ref }))
)

;; ========================================
;; READ-ONLY INTERFACE
;; ========================================

;; Retrieve authorization status for asset and principal
(define-read-only (get-authorization-status (asset-ref uint) (requester-addr principal))
  (ok (check-access-rights asset-ref requester-addr))
)

;; ========================================
;; OWNERSHIP TRANSFER HANDLERS
;; ========================================

;; Transfer asset ownership to new principal
(define-public (transfer-asset-ownership (asset-ref uint) (new-owner-addr principal))
  (let
    (
      (asset-data (unwrap! (map-get? holdings-database { asset-ref: asset-ref }) ERROR_NOT_FOUND))
    )
    (asserts! (does-asset-exist asset-ref) ERROR_NOT_FOUND)
    (asserts! (verify-ownership asset-ref tx-sender) ERROR_ACCESS_DENIED)
    (asserts! (not (is-eq new-owner-addr tx-sender)) ERROR_BAD_TOKEN)
    (asserts! (is-valid-principal new-owner-addr) ERROR_BAD_PRINCIPAL)

    (map-set holdings-database
      { asset-ref: asset-ref }
      (merge asset-data { owner-addr: new-owner-addr })
    )

    (map-set access-control-matrix
      { asset-ref: asset-ref, requester-addr: new-owner-addr }
      {
        is-authorized: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

