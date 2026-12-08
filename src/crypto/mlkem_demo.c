#include <stdio.h>
#include <stdlib.h>

#include <oqs/oqs.h>
#include <openssl/crypto.h>

int main(void)
{
    int exit_status = EXIT_FAILURE;

    OQS_KEM *kem = NULL;

    uint8_t *public_key = NULL;
    uint8_t *secret_key = NULL;
    uint8_t *ciphertext = NULL;
    uint8_t *shared_secret_bob = NULL;
    uint8_t *shared_secret_alice = NULL;

    printf("\n====================================\n");
    printf("       KWANTARA ML-KEM-768 DEMO\n");
    printf("====================================\n");

    /* 1. Initialize ML-KEM-768 */
    kem = OQS_KEM_new("ML-KEM-768");

    if (kem == NULL) {
        fprintf(stderr, "[ERROR] ML-KEM-768 is unavailable.\n");
        goto cleanup;
    }

    /* 2. Allocate cryptographic buffers */
    public_key = malloc(kem->length_public_key);
    secret_key = malloc(kem->length_secret_key);
    ciphertext = malloc(kem->length_ciphertext);
    shared_secret_bob = malloc(kem->length_shared_secret);
    shared_secret_alice = malloc(kem->length_shared_secret);

    if (!public_key || !secret_key || !ciphertext ||
        !shared_secret_bob || !shared_secret_alice) {
        fprintf(stderr, "[ERROR] Memory allocation failed.\n");
        goto cleanup;
    }

    /* 3. Alice generates a key pair */
    if (OQS_KEM_keypair(kem, public_key, secret_key) != OQS_SUCCESS) {
        fprintf(stderr, "[ERROR] Key generation failed.\n");
        goto cleanup;
    }

    printf("[PASS] Alice generated an ML-KEM-768 key pair.\n");

    /* 4. Bob encapsulates a shared secret */
    if (OQS_KEM_encaps(
            kem,
            ciphertext,
            shared_secret_bob,
            public_key
        ) != OQS_SUCCESS) {
        fprintf(stderr, "[ERROR] Encapsulation failed.\n");
        goto cleanup;
    }

    printf("[PASS] Bob encapsulated a shared secret.\n");

    /* 5. Alice decapsulates the ciphertext */
    if (OQS_KEM_decaps(
            kem,
            shared_secret_alice,
            ciphertext,
            secret_key
        ) != OQS_SUCCESS) {
        fprintf(stderr, "[ERROR] Decapsulation failed.\n");
        goto cleanup;
    }

    printf("[PASS] Alice decapsulated the ciphertext.\n");

    /* 6. Verify both parties derived identical secrets */
    if (CRYPTO_memcmp(
            shared_secret_bob,
            shared_secret_alice,
            kem->length_shared_secret
        ) != 0) {
        fprintf(stderr, "[FAIL] Shared secrets do not match.\n");
        goto cleanup;
    }

    printf("[PASS] Shared secrets match!\n");
    printf("[SUCCESS] ML-KEM-768 demonstration completed.\n");

    exit_status = EXIT_SUCCESS;

cleanup:

    /* 7. Securely cleanse sensitive memory */
    if (secret_key)
        OQS_MEM_cleanse(secret_key, kem->length_secret_key);

    if (shared_secret_bob)
        OQS_MEM_cleanse(shared_secret_bob, kem->length_shared_secret);

    if (shared_secret_alice)
        OQS_MEM_cleanse(shared_secret_alice, kem->length_shared_secret);

    free(public_key);
    free(secret_key);
    free(ciphertext);
    free(shared_secret_bob);
    free(shared_secret_alice);

    OQS_KEM_free(kem);

    printf("====================================\n\n");

    return exit_status;
}
