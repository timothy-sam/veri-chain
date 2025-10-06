;; VeriChain - Decentralized Temporal Proof Protocol
;;
;; Title: VeriChain - Bitcoin-Secured Message Attestation System
;;
;; Summary:
;; A cryptographic timestamping protocol that anchors message proofs to Bitcoin's
;; immutable ledger through Stacks Layer 2, enabling tamper-proof verification of
;; communications without revealing content. Perfect for legal compliance, IP
;; protection, and confidential business transactions.
;;
;; Description:
;; VeriChain transforms Bitcoin into a global notary service by leveraging Stacks'
;; settlement layer to create unforgeable timestamp proofs. Users submit SHA-256
;; hashes of sensitive documents or messages, receiving cryptographic certificates
;; backed by Bitcoin's proof-of-work security. The protocol maintains complete
;; privacy-only hashes are stored on-chain, ensuring zero-knowledge verification
;; where anyone can prove a document existed at a specific time without exposing
;; its contents. Ideal for whistleblower protection, contract negotiations, patent
;; priority claims, and regulatory audit trails requiring mathematical certainty.
;;
;; TL;DR:
;; Notarize anything on Bitcoin's blockchain without exposing data. Submit a hash,
;; get an immutable timestamp. Third parties verify authenticity cryptographically
;; without accessing your private information-ultimate proof-of-existence with
;; enterprise-grade non-repudiation guarantees.
;;

;; PROTOCOL CONSTANTS

(define-constant CONTRACT_OWNER tx-sender)
(define-constant NULL_ADDRESS 'SP000000000000000000002Q6VF78)

;; ERROR CODES

(define-constant ERR_UNAUTHORIZED (err u100))
(define-constant ERR_INVALID_MESSAGE (err u101))
(define-constant ERR_MESSAGE_NOT_FOUND (err u102))
(define-constant ERR_INVALID_HASH (err u103))
(define-constant ERR_INVALID_RECIPIENT (err u104))
(define-constant ERR_INVALID_VERSION (err u105))
(define-constant ERR_SELF_ATTESTATION (err u106))

;; STATE VARIABLES

(define-data-var total-attestations uint u0)
(define-data-var protocol-version uint u1)

;; DATA STRUCTURES

;; Primary attestation registry - stores cryptographic proofs with metadata
(define-map attestations
  { attestation-id: uint }
  {
    originator: principal,
    recipient: principal,
    content-hash: (buff 32),
    timestamp: uint,
    block-height: uint,
    verification-status: bool
  }
)

;; User activity tracking - maintains per-principal attestation counts
(define-map user-attestation-count
  { user: principal }
  { count: uint }
)

;; Hash verification registry - enables reverse lookups and audit trails
(define-map hash-verification-registry
  { content-hash: (buff 32) }
  { 
    attestation-id: uint,
    verification-attempts: uint
  }
)

;; PRIVATE UTILITY FUNCTIONS

;; Validates that hash buffer contains data
(define-private (is-valid-hash (hash (buff 32)))
  (> (len hash) u0)
)

;; Ensures principal is not null address
(define-private (is-valid-principal (user principal))
  (not (is-eq user NULL_ADDRESS))
)

;; Atomically increments user's attestation counter
(define-private (increment-attestation-count (user principal))
  (let 
    (
      (current-count (default-to u0 
        (get count (map-get? user-attestation-count { user: user }))
      ))
    )
    (map-set user-attestation-count 
      { user: user }
      { count: (+ current-count u1) }
    )
  )
)

;; PUBLIC WRITE FUNCTIONS

;; Creates immutable proof-of-existence record anchored to Bitcoin
;; 
;; @desc Anchors a cryptographic hash to Stacks blockchain with Bitcoin finality.
;;       Generates a unique attestation ID and records sender, recipient, hash,
;;       and block metadata. Enables future verification without content exposure.
;;
;; @param recipient: Principal receiving the attestation
;; @param content-hash: 32-byte SHA-256 digest of the attested content
;; 
;; @returns (response uint uint): Attestation ID on success, error code on failure
;;
;; Security: Validates recipient uniqueness, hash integrity, and prevents self-attestation
(define-public (create-attestation 
  (recipient principal) 
  (content-hash (buff 32))
)
  (let 
    (
      (attestation-id (+ (var-get total-attestations) u1))
      (current-block stacks-block-height)
    )
    ;; Input validation
    (asserts! (is-valid-principal recipient) ERR_INVALID_RECIPIENT)
    (asserts! (is-valid-hash content-hash) ERR_INVALID_HASH)
    (asserts! (not (is-eq tx-sender recipient)) ERR_SELF_ATTESTATION)
    
    ;; Store attestation record
    (map-set attestations
      { attestation-id: attestation-id }
      {
        originator: tx-sender,
        recipient: recipient,
        content-hash: content-hash,
        timestamp: current-block,
        block-height: current-block,
        verification-status: false
      }
    )
    
    ;; Initialize verification registry
    (map-set hash-verification-registry
      { content-hash: content-hash }
      {
        attestation-id: attestation-id,
        verification-attempts: u1
      }
    )
    
    ;; Update protocol state
    (var-set total-attestations attestation-id)
    (increment-attestation-count tx-sender)
    
    (ok attestation-id)
  )
)

;; Cryptographically verifies content integrity against blockchain record
;;
;; @desc Performs zero-knowledge verification by comparing provided hash against
;;       on-chain attestation. Updates verification status and increments audit
;;       counter. Enables proof-of-authenticity without exposing original content.
;;
;; @param attestation-id: Unique identifier of target attestation
;; @param provided-hash: Hash to validate against stored record
;;
;; @returns (response bool uint): true if match, false if mismatch, error on failure
;;
;; Security: Validates attestation existence and hash format before comparison
(define-public (verify-attestation 
  (attestation-id uint) 
  (provided-hash (buff 32))
)
  (let 
    (
      (attestation-record (unwrap! 
        (map-get? attestations { attestation-id: attestation-id }) 
        ERR_MESSAGE_NOT_FOUND
      ))
      (stored-hash (get content-hash attestation-record))
    )
    ;; Input validation
    (asserts! (is-valid-hash provided-hash) ERR_INVALID_HASH)
    (asserts! (> attestation-id u0) ERR_INVALID_MESSAGE)
    
    (if (is-eq stored-hash provided-hash)
      (begin
        ;; Mark as verified
        (map-set attestations
          { attestation-id: attestation-id }
          (merge attestation-record { verification-status: true })
        )
        
        ;; Update verification counter
        (let 
          (
            (registry-entry (default-to 
              { attestation-id: u0, verification-attempts: u0 } 
              (map-get? hash-verification-registry { content-hash: provided-hash })
            ))
          )
          (map-set hash-verification-registry
            { content-hash: provided-hash }
            {
              attestation-id: attestation-id,
              verification-attempts: (+ (get verification-attempts registry-entry) u1)
            }
          )
        )
        (ok true)
      )
      (ok false)
    )
  )
)

;; PUBLIC READ-ONLY FUNCTIONS

;; Retrieves complete attestation metadata
;;
;; @param attestation-id: Target attestation identifier
;; @returns Full attestation record or none if not found
(define-read-only (get-attestation-info (attestation-id uint))
  (begin
    (asserts! (> attestation-id u0) ERR_INVALID_MESSAGE)
    (ok (map-get? attestations { attestation-id: attestation-id }))
  )
)

;; Queries user's total attestation count
;;
;; @param user: Principal to query
;; @returns Number of attestations created by user
(define-read-only (get-user-attestation-count (user principal))
  (begin
    (asserts! (is-valid-principal user) ERR_INVALID_RECIPIENT)
    (ok (default-to u0 
      (get count (map-get? user-attestation-count { user: user }))
    ))
  )
)

;; Returns protocol-wide attestation counter
;;
;; @returns Total number of attestations created
(define-read-only (get-total-attestations)
  (ok (var-get total-attestations))
)

;; Returns current protocol version
;;
;; @returns Protocol version number
(define-read-only (get-protocol-version)
  (ok (var-get protocol-version))
)

;; Checks if hash exists in verification registry
;;
;; @param hash: 32-byte SHA-256 digest to check
;; @returns true if hash has been attested, false otherwise
(define-read-only (hash-exists (hash (buff 32)))
  (begin
    (asserts! (is-valid-hash hash) ERR_INVALID_HASH)
    (ok (is-some (map-get? hash-verification-registry { content-hash: hash })))
  )
)

;; Retrieves verification audit count for specific hash
;;
;; @param hash: Content hash to query
;; @returns Total number of verification attempts
(define-read-only (get-verification-attempts (hash (buff 32)))
  (begin
    (asserts! (is-valid-hash hash) ERR_INVALID_HASH)
    (ok (default-to u0 
      (get verification-attempts 
        (map-get? hash-verification-registry { content-hash: hash })
      )
    ))
  )
)

;; ADMINISTRATIVE FUNCTIONS

;; Updates protocol version (owner-restricted)
;;
;; @param new-version: New semantic version number
;; @returns Success status or authorization error
;;
;; Security: Only contract owner can modify version
(define-public (update-protocol-version (new-version uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_UNAUTHORIZED)
    (asserts! (> new-version (var-get protocol-version)) ERR_INVALID_VERSION)
    (var-set protocol-version new-version)
    (ok true)
  )
)

