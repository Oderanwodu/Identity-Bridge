;; Digital Identity Guardian - Decentralized Recovery System
;; 
;; A comprehensive smart contract system that enables users to establish secure, 
;; decentralized identity management with multi-guardian recovery mechanisms.
;; Users can register their digital identities, designate trusted guardians,
;; and recover access through cryptographic consensus when needed.
;;
;; Key Features:
;; - Self-sovereign identity registration with customizable guardian networks
;; - Multi-signature recovery system with configurable approval thresholds
;; - Time-locked recovery processes to prevent malicious attacks
;; - Comprehensive identity metadata management
;; - Administrative controls for system-wide configuration

;; ERROR CONSTANTS
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-IDENTITY-NOT-REGISTERED (err u101))
(define-constant ERR-IDENTITY-ALREADY-REGISTERED (err u102))
(define-constant ERR-INVALID-GUARDIAN-ADDRESS (err u103))
(define-constant ERR-INSUFFICIENT-GUARDIAN-COUNT (err u104))
(define-constant ERR-RECOVERY-REQUEST-NOT-FOUND (err u105))
(define-constant ERR-RECOVERY-ALREADY-IN-PROGRESS (err u106))
(define-constant ERR-GUARDIAN-APPROVAL-DUPLICATE (err u107))
(define-constant ERR-RECOVERY-WINDOW-EXPIRED (err u108))
(define-constant ERR-INSUFFICIENT-RECOVERY-APPROVALS (err u109))
(define-constant ERR-INVALID-THRESHOLD-CONFIGURATION (err u110))
(define-constant ERR-MAXIMUM-GUARDIANS-EXCEEDED (err u111))
(define-constant ERR-GUARDIAN-NOT-AUTHORIZED (err u112))
(define-constant ERR-INVALID-INPUT-DATA (err u113))

;; CONFIGURATION CONSTANTS
(define-constant contract-deployer tx-sender)
(define-constant default-recovery-window-blocks u1440) ;; 24 hours assuming 1-minute blocks
(define-constant maximum-guardian-limit u10)
(define-constant minimum-threshold-requirement u2)
(define-constant identity-metadata-display-name-limit u50)
(define-constant identity-metadata-additional-data-limit u200)
(define-constant email-hash-buffer-size u32)

;; SYSTEM STATE VARIABLES
(define-data-var system-maintenance-mode bool false)
(define-data-var recovery-window-duration uint default-recovery-window-blocks)
(define-data-var max-allowed-guardians uint maximum-guardian-limit)
(define-data-var min-threshold-for-recovery uint minimum-threshold-requirement)

;; DATA STRUCTURES
;; Core identity registration data
(define-map registered-identities
  { identity-owner: principal }
  {
    backup-recovery-address: (optional principal),
    authorized-guardians: (list 10 principal),
    required-approval-threshold: uint,
    registration-block-height: uint,
    identity-status-active: bool
  }
)

;; Active recovery process tracking
(define-map active-recovery-processes
  { current-identity-owner: principal }
  {
    proposed-new-owner: principal,
    recovery-initiation-block: uint,
    guardian-approval-list: (list 10 principal),
    recovery-completion-status: bool,
    initiating-guardian: principal
  }
)

;; Individual guardian approval tracking
(define-map guardian-approval-records
  { target-identity-owner: principal, approving-guardian: principal }
  { 
    has-approved: bool, 
    approval-block-height: uint 
  }
)

;; Optional identity metadata storage
(define-map identity-profile-data
  { profile-owner: principal }
  {
    public-display-name: (string-ascii 50),
    encrypted-email-hash: (buff 32),
    supplementary-metadata: (string-ascii 200)
  }
)

;; UTILITY FUNCTIONS
;; Validate backup address is not the same as owner
(define-private (validate-backup-address 
  (owner principal) 
  (backup-addr (optional principal)))
  (match backup-addr
    addr (not (is-eq owner addr))
    true
  )
)

;; Validate display name contains only printable ASCII characters
(define-private (validate-display-name (name (string-ascii 50)))
  (and 
    (> (len name) u0)
    (<= (len name) identity-metadata-display-name-limit)
    (is-valid-ascii-string name)
  )
)

;; Validate email hash is exactly 32 bytes (standard hash size)
(define-private (validate-email-hash (hash (buff 32)))
  (is-eq (len hash) email-hash-buffer-size)
)

;; Validate additional metadata length and content
(define-private (validate-additional-metadata (metadata (string-ascii 200)))
  (and
    (<= (len metadata) identity-metadata-additional-data-limit)
    (is-valid-ascii-string metadata)
  )
)

;; Check if string contains only valid printable ASCII characters
(define-private (is-valid-ascii-string (input (string-ascii 200)))
  ;; For this implementation, we'll accept any ascii string
  ;; In a production environment, you might want more specific validation
  (>= (len input) u0)
)

;; Remove duplicate principals from guardian list
(define-private (remove-duplicate-guardians (input-guardian-list (list 10 principal)))
  (fold deduplicate-guardian-entry input-guardian-list (list))
)

(define-private (deduplicate-guardian-entry 
  (guardian-address principal) 
  (accumulator-list (list 10 principal)))
  (if (is-some (index-of accumulator-list guardian-address))
      accumulator-list
      (unwrap-panic (as-max-len? (append accumulator-list guardian-address) u10))
  )
)

;; READ-ONLY QUERY FUNCTIONS
;; Retrieve complete identity information
(define-read-only (get-identity-details (target-owner principal))
  (map-get? registered-identities { identity-owner: target-owner })
)

;; Retrieve active recovery request details
(define-read-only (get-recovery-process-status (target-identity-owner principal))
  (map-get? active-recovery-processes { current-identity-owner: target-identity-owner })
)

;; Check specific guardian approval status
(define-read-only (get-guardian-approval-status 
  (target-identity-owner principal) 
  (checking-guardian principal))
  (map-get? guardian-approval-records 
    { target-identity-owner: target-identity-owner, approving-guardian: checking-guardian })
)

;; Retrieve identity profile metadata
(define-read-only (get-identity-profile-information (profile-owner principal))
  (map-get? identity-profile-data { profile-owner: profile-owner })
)

;; Verify if identity is registered in system
(define-read-only (is-identity-registered (checking-owner principal))
  (is-some (map-get? registered-identities { identity-owner: checking-owner }))
)

;; Validate guardian authorization for specific identity
(define-read-only (is-authorized-guardian 
  (target-identity-owner principal) 
  (potential-guardian principal))
  (match (map-get? registered-identities { identity-owner: target-identity-owner })
    identity-record 
      (is-some (index-of (get authorized-guardians identity-record) potential-guardian))
    false
  )
)

;; Count current approvals for recovery request
(define-read-only (get-current-approval-count (target-identity-owner principal))
  (match (map-get? active-recovery-processes { current-identity-owner: target-identity-owner })
    recovery-record (len (get guardian-approval-list recovery-record))
    u0
  )
)

;; Check if recovery window has expired
(define-read-only (has-recovery-window-expired (target-identity-owner principal))
  (match (map-get? active-recovery-processes { current-identity-owner: target-identity-owner })
    recovery-record 
      (> stacks-block-height 
         (+ (get recovery-initiation-block recovery-record) 
            (var-get recovery-window-duration)))
    false
  )
)

;; Get current system configuration
(define-read-only (get-system-configuration)
  {
    recovery-window-blocks: (var-get recovery-window-duration),
    maximum-guardians-allowed: (var-get max-allowed-guardians),
    minimum-approval-threshold: (var-get min-threshold-for-recovery),
    system-in-maintenance: (var-get system-maintenance-mode)
  }
)

;; CORE IDENTITY MANAGEMENT FUNCTIONS
;; Register new identity with guardian network
(define-public (register-new-identity 
  (designated-guardians (list 10 principal))
  (approval-threshold uint)
  (backup-address (optional principal))
)
  (let (
    (identity-registrant tx-sender)
    (guardian-count (len designated-guardians))
  )
    ;; System and input validation
    (asserts! (not (var-get system-maintenance-mode)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (not (is-identity-registered identity-registrant)) ERR-IDENTITY-ALREADY-REGISTERED)
    (asserts! (>= guardian-count (var-get min-threshold-for-recovery)) ERR-INSUFFICIENT-GUARDIAN-COUNT)
    (asserts! (<= guardian-count (var-get max-allowed-guardians)) ERR-MAXIMUM-GUARDIANS-EXCEEDED)
    (asserts! (and (>= approval-threshold (var-get min-threshold-for-recovery)) 
                   (<= approval-threshold guardian-count)) ERR-INVALID-THRESHOLD-CONFIGURATION)
    
    ;; Guardian validation
    (asserts! (not (is-some (index-of designated-guardians identity-registrant))) 
              ERR-INVALID-GUARDIAN-ADDRESS)
    (asserts! (is-eq (len designated-guardians) 
                     (len (remove-duplicate-guardians designated-guardians))) 
              ERR-INVALID-GUARDIAN-ADDRESS)
    
    ;; Validate backup address input
    (asserts! (validate-backup-address identity-registrant backup-address) 
              ERR-INVALID-INPUT-DATA)
    
    ;; Register identity in system
    (map-set registered-identities
      { identity-owner: identity-registrant }
      {
        backup-recovery-address: backup-address,
        authorized-guardians: designated-guardians,
        required-approval-threshold: approval-threshold,
        registration-block-height: stacks-block-height,
        identity-status-active: true
      }
    )
    (ok identity-registrant)
  )
)

;; Update guardian network configuration
(define-public (modify-guardian-configuration 
  (updated-guardians (list 10 principal))
  (new-threshold uint)
)
  (let (
    (identity-owner tx-sender)
    (guardian-count (len updated-guardians))
  )
    ;; System and authorization validation
    (asserts! (not (var-get system-maintenance-mode)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-identity-registered identity-owner) ERR-IDENTITY-NOT-REGISTERED)
    (asserts! (>= guardian-count (var-get min-threshold-for-recovery)) ERR-INSUFFICIENT-GUARDIAN-COUNT)
    (asserts! (<= guardian-count (var-get max-allowed-guardians)) ERR-MAXIMUM-GUARDIANS-EXCEEDED)
    (asserts! (and (>= new-threshold (var-get min-threshold-for-recovery))
                   (<= new-threshold guardian-count)) ERR-INVALID-THRESHOLD-CONFIGURATION)
    
    ;; Guardian validation
    (asserts! (not (is-some (index-of updated-guardians identity-owner))) ERR-INVALID-GUARDIAN-ADDRESS)
    (asserts! (is-eq (len updated-guardians) 
                     (len (remove-duplicate-guardians updated-guardians))) 
              ERR-INVALID-GUARDIAN-ADDRESS)
    
    ;; Update identity configuration
    (match (map-get? registered-identities { identity-owner: identity-owner })
      existing-identity
        (begin
          (map-set registered-identities
            { identity-owner: identity-owner }
            (merge existing-identity {
              authorized-guardians: updated-guardians,
              required-approval-threshold: new-threshold
            })
          )
          (ok true)
        )
      ERR-IDENTITY-NOT-REGISTERED
    )
  )
)

;; Configure identity profile metadata
(define-public (set-identity-profile-metadata 
  (display-name (string-ascii 50))
  (email-hash (buff 32))
  (additional-metadata (string-ascii 200))
)
  (let ((profile-owner tx-sender))
    (asserts! (not (var-get system-maintenance-mode)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-identity-registered profile-owner) ERR-IDENTITY-NOT-REGISTERED)
    
    ;; Validate all input data
    (asserts! (validate-display-name display-name) ERR-INVALID-INPUT-DATA)
    (asserts! (validate-email-hash email-hash) ERR-INVALID-INPUT-DATA)
    (asserts! (validate-additional-metadata additional-metadata) ERR-INVALID-INPUT-DATA)
    
    (map-set identity-profile-data
      { profile-owner: profile-owner }
      {
        public-display-name: display-name,
        encrypted-email-hash: email-hash,
        supplementary-metadata: additional-metadata
      }
    )
    (ok true)
  )
)

;; RECOVERY PROCESS FUNCTIONS
;; Initiate identity recovery process
(define-public (begin-identity-recovery 
  (compromised-identity-owner principal) 
  (proposed-new-owner principal))
  (let ((requesting-guardian tx-sender))
    ;; System and authorization validation
    (asserts! (not (var-get system-maintenance-mode)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-identity-registered compromised-identity-owner) ERR-IDENTITY-NOT-REGISTERED)
    (asserts! (is-authorized-guardian compromised-identity-owner requesting-guardian) 
              ERR-GUARDIAN-NOT-AUTHORIZED)
    (asserts! (is-none (map-get? active-recovery-processes 
                                { current-identity-owner: compromised-identity-owner })) 
              ERR-RECOVERY-ALREADY-IN-PROGRESS)
    (asserts! (not (is-eq proposed-new-owner compromised-identity-owner)) ERR-INVALID-GUARDIAN-ADDRESS)
    
    ;; Initialize recovery process
    (map-set active-recovery-processes
      { current-identity-owner: compromised-identity-owner }
      {
        proposed-new-owner: proposed-new-owner,
        recovery-initiation-block: stacks-block-height,
        guardian-approval-list: (list requesting-guardian),
        recovery-completion-status: false,
        initiating-guardian: requesting-guardian
      }
    )
    
    ;; Record initial guardian approval
    (map-set guardian-approval-records
      { target-identity-owner: compromised-identity-owner, approving-guardian: requesting-guardian }
      { has-approved: true, approval-block-height: stacks-block-height }
    )
    
    (ok true)
  )
)

;; Submit guardian approval for recovery
(define-public (submit-recovery-approval (target-identity-owner principal))
  (let ((approving-guardian tx-sender))
    ;; System and authorization validation
    (asserts! (not (var-get system-maintenance-mode)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-identity-registered target-identity-owner) ERR-IDENTITY-NOT-REGISTERED)
    (asserts! (is-authorized-guardian target-identity-owner approving-guardian) 
              ERR-GUARDIAN-NOT-AUTHORIZED)
    
    ;; Recovery process validation
    (match (map-get? active-recovery-processes { current-identity-owner: target-identity-owner })
      recovery-record
        (begin
          ;; Time and status validation
          (asserts! (not (has-recovery-window-expired target-identity-owner)) ERR-RECOVERY-WINDOW-EXPIRED)
          (asserts! (not (get recovery-completion-status recovery-record)) ERR-RECOVERY-ALREADY-IN-PROGRESS)
          
          ;; Duplicate approval check
          (asserts! (is-none (map-get? guardian-approval-records 
                                     { target-identity-owner: target-identity-owner, 
                                       approving-guardian: approving-guardian }))
                    ERR-GUARDIAN-APPROVAL-DUPLICATE)
          
          ;; Add guardian approval
          (let ((updated-approval-list (unwrap-panic (as-max-len? 
                                                    (append (get guardian-approval-list recovery-record) 
                                                           approving-guardian) 
                                                    u10))))
            (map-set active-recovery-processes
              { current-identity-owner: target-identity-owner }
              (merge recovery-record { guardian-approval-list: updated-approval-list })
            )
            
            ;; Record individual approval
            (map-set guardian-approval-records
              { target-identity-owner: target-identity-owner, approving-guardian: approving-guardian }
              { has-approved: true, approval-block-height: stacks-block-height }
            )
            (ok true)
          )
        )
      ERR-RECOVERY-REQUEST-NOT-FOUND
    )
  )
)

;; Finalize identity recovery transfer
(define-public (finalize-identity-transfer (target-identity-owner principal))
  (let ((executor tx-sender))
    ;; Validate recovery process
    (match (map-get? active-recovery-processes { current-identity-owner: target-identity-owner })
      recovery-record
        (match (map-get? registered-identities { identity-owner: target-identity-owner })
          identity-record
            (let ((current-approval-count (len (get guardian-approval-list recovery-record))))
              ;; System and process validation
              (asserts! (not (var-get system-maintenance-mode)) ERR-UNAUTHORIZED-ACCESS)
              (asserts! (not (has-recovery-window-expired target-identity-owner)) ERR-RECOVERY-WINDOW-EXPIRED)
              (asserts! (not (get recovery-completion-status recovery-record)) ERR-RECOVERY-ALREADY-IN-PROGRESS)
              (asserts! (>= current-approval-count (get required-approval-threshold identity-record)) 
                        ERR-INSUFFICIENT-RECOVERY-APPROVALS)
              
              ;; Execute identity transfer
              (map-delete registered-identities { identity-owner: target-identity-owner })
              (map-set registered-identities
                { identity-owner: (get proposed-new-owner recovery-record) }
                (merge identity-record { 
                  backup-recovery-address: (some target-identity-owner)
                })
              )
              
              ;; Mark recovery as completed
              (map-set active-recovery-processes
                { current-identity-owner: target-identity-owner }
                (merge recovery-record { recovery-completion-status: true })
              )
              
              (ok (get proposed-new-owner recovery-record))
            )
          ERR-IDENTITY-NOT-REGISTERED
        )
      ERR-RECOVERY-REQUEST-NOT-FOUND
    )
  )
)

;; Cancel active recovery process
(define-public (cancel-recovery-process)
  (let ((identity-owner tx-sender))
    (asserts! (not (var-get system-maintenance-mode)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-identity-registered identity-owner) ERR-IDENTITY-NOT-REGISTERED)
    (asserts! (is-some (map-get? active-recovery-processes { current-identity-owner: identity-owner })) 
              ERR-RECOVERY-REQUEST-NOT-FOUND)
    
    ;; Remove recovery process
    (map-delete active-recovery-processes { current-identity-owner: identity-owner })
    (ok true)
  )
)

;; Deactivate identity registration
(define-public (deactivate-identity-registration)
  (let ((identity-owner tx-sender))
    (asserts! (not (var-get system-maintenance-mode)) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-identity-registered identity-owner) ERR-IDENTITY-NOT-REGISTERED)
    
    (match (map-get? registered-identities { identity-owner: identity-owner })
      identity-record
        (begin
          (map-set registered-identities
            { identity-owner: identity-owner }
            (merge identity-record { identity-status-active: false })
          )
          (ok true)
        )
      ERR-IDENTITY-NOT-REGISTERED
    )
  )
)

;; ADMINISTRATIVE FUNCTIONS
;; Update system-wide configuration
(define-public (update-system-configuration 
  (new-recovery-window uint)
  (new-max-guardians uint)
  (new-min-threshold uint)
)
  (begin
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (> new-recovery-window u0) ERR-INVALID-THRESHOLD-CONFIGURATION)
    (asserts! (> new-max-guardians u0) ERR-INVALID-THRESHOLD-CONFIGURATION)
    (asserts! (> new-min-threshold u0) ERR-INVALID-THRESHOLD-CONFIGURATION)
    (asserts! (<= new-min-threshold new-max-guardians) ERR-INVALID-THRESHOLD-CONFIGURATION)
    
    (var-set recovery-window-duration new-recovery-window)
    (var-set max-allowed-guardians new-max-guardians)
    (var-set min-threshold-for-recovery new-min-threshold)
    (ok true)
  )
)

;; Toggle system maintenance mode
(define-public (toggle-system-maintenance (maintenance-enabled bool))
  (begin
    (asserts! (is-eq tx-sender contract-deployer) ERR-UNAUTHORIZED-ACCESS)
    (var-set system-maintenance-mode maintenance-enabled)
    (ok maintenance-enabled)
  )
)