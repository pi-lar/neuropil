//
// SPDX-FileCopyrightText: 2016-2027 by pi-lar GmbH
// SPDX-License-Identifier: OSL-3.0
//

#include "np_bootstrap.h"

#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "sodium.h"

#include "neuropil_attributes.h"
#include "neuropil_log.h"

#include "core/np_comp_msgproperty.h"
#include "identity/np_keystore.h"
#include "util/np_cupidtrie.h"
#include "util/np_event.h"

#include "np_constants.h"
#include "np_eventqueue.h"
#include "np_evloop.h"
#include "np_jobqueue.h"
#include "np_key.h"
#include "np_keycache.h"
#include "np_legacy.h"
#include "np_log.h"
#include "np_message.h"
#include "np_responsecontainer.h"
#include "np_settings.h"
#include "np_util.h"

#ifndef NP_BOOTSTRAP_REACHABLE_CHECK_INTERVAL
#define NP_BOOTSTRAP_REACHABLE_CHECK_INTERVAL (NP_PI * 10)
#endif

#ifndef MISC_REJOIN_BOOTSTRAP_INTERVAL_SEC
#define MISC_REJOIN_BOOTSTRAP_INTERVAL_SEC (NP_PI)
#endif

static const char *NP_BOOTSTRAP_SUBJECT       = "urn:np:bootstrap:v1:heartbeat";
static const char *NP_BOOTSTRAP_ATTRIBUTE_SRV = "urn:np:bootstrap:v1:srv";
static const char *NP_BOOTSTRAP_ATTRIBUTE_ADDRESS =
    "urn:np:bootstrap:v1:address";

struct np_bootstrap_node {
  np_id          fingerprint;
  unsigned char *public_key[NP_PUBLIC_KEY_BYTES];
  char           address[256];
  unsigned char  signed_random[NP_FINGERPRINT_BYTES + NP_SIGNATURE_BYTES];
  double         last_update;
};

np_module_struct(bootstrap) {
  np_state_t *context;

  enum np_bootstrap_opmode mode;
  struct np_bootstrap_node self;
  TSP(struct np_cupidtrie, bootstrap_clients);
  TSP(struct np_cupidtrie, bootstrap_server);

  np_id keystore_client_id;
  np_id keystore_server_id;
};

// compare function to find select all entries
static int8_t _np_compare_bootstrap_node(NP_UNUSED struct np_map_reduce_s *mr,
                                         NP_UNUSED const void *element) {
  // visit all elements / it won't be thousands
  return 0;
}

// map function to select bootstrap server matching a specific SRV
static bool _np_bootstrap_map_select_node(struct np_map_reduce_s *mr,
                                          const void             *element) {

  struct np_bootstrap_node *bootstrap_node =
      (struct np_bootstrap_node *)element;
  struct np_token *token = (struct np_token *)mr->map_args.io;

  // Generate the expected attribute key for this bootstrap node to find it in
  // the attributes of the token
  np_subject bt_server_fp = {0};
  assert(sizeof(bt_server_fp) == sizeof(bootstrap_node->fingerprint));
  memcpy(bt_server_fp, bootstrap_node->fingerprint, NP_FINGERPRINT_BYTES);
  np_generate_subject(&bt_server_fp,
                      NP_BOOTSTRAP_ATTRIBUTE_SRV,
                      strnlen(NP_BOOTSTRAP_ATTRIBUTE_SRV, 25));

  struct np_data_conf *srv_conf = NULL;
  unsigned char       *srv_data = NULL;
  if (np_data_ok == np_get_token_attr_bin(token,
                                          (char *)bt_server_fp,
                                          &srv_conf,
                                          &srv_data)) {
    // Store the bootstrap node and SRV data for reduce function
    sll_append(void_ptr, mr->map_result, bootstrap_node);
  }

  return true;
}

// reduce function to verify and validate signatures
static bool _np_bootstrap_reduce_verify_signature(struct np_map_reduce_s *mr,
                                                  const void *element) {

  struct np_token          *token = (struct np_token *)mr->reduce_args.io;
  struct np_bootstrap_node *bootstrap_node =
      (struct np_bootstrap_node *)element;

  // Lookup signed random value attribute to authenticate
  // Generate the expected subject for this bootstrap node to find its attribute
  np_subject bt_server_fp = {0};
  memcpy(bt_server_fp, bootstrap_node->fingerprint, NP_FINGERPRINT_BYTES);
  np_generate_subject(&bt_server_fp,
                      NP_BOOTSTRAP_ATTRIBUTE_SRV,
                      strnlen(NP_BOOTSTRAP_ATTRIBUTE_SRV, 25));

  struct np_data_conf *srv_conf = NULL;
  unsigned char       *srv_data = NULL;
  if (np_data_ok == np_get_token_attr_bin(token,
                                          (char *)bt_server_fp,
                                          &srv_conf,
                                          &srv_data)) {

    // Extract random value and signature from srv_data
    // Format: random_value (NP_FINGERPRINT_BYTES) | signature
    // (NP_FINGERPRINT_BYTES)
    unsigned char *random_value = srv_data;
    unsigned char *signature    = srv_data + NP_FINGERPRINT_BYTES;

    // Create crypto context for bootstrap node
    np_crypto_t crypto = {0};
    np_crypto_init(&crypto);
    assert(sizeof(bootstrap_node->public_key) ==
           sizeof(crypto.ed25519_public_key));
    memcpy(crypto.ed25519_public_key,
           bootstrap_node->public_key,
           NP_PUBLIC_KEY_BYTES);
    crypto.ed25519_public_key_is_set = true;

    // Verify the signature
    if (np_crypto_verify_signature(&crypto,
                                   signature,
                                   random_value,
                                   NP_FINGERPRINT_BYTES) == 0) {
      // log_msg(LOG_INFO,
      //         token->uuid,
      //         "SRV signature validation successful for node %s",
      //         np_id_str(token_fp_str, bootstrap_node->fingerprint));
      mr->reduce_result = (void *)true; // Set result to indicate success
    } else {
      // log_msg(LOG_WARNING,
      //         token->uuid,
      //         "SRV signature validation failed for node %s",
      //         np_id_str(token_fp_str, bootstrap_node->fingerprint));
    }
    randombytes_buf(&crypto, sizeof(np_crypto_t));
  }
  return true;
}

static bool _np_bootstrap_authorize(np_context *ac, struct np_token *token) {
  np_ctx_cast(ac);

  bool  authz_result                               = false;
  np_id token_fp                                   = {0};
  char  token_fp_str[NP_FINGERPRINT_BYTES * 2 + 1] = {0};

  np_token_fingerprint(context, *token, false, &token_fp);
  uintptr_t *bni_data = NULL;

  if (FLAG_CMP(np_module(bootstrap)->mode, BOOTSTRAP_CLIENT)) {
    np_spinlock_lock(&np_module(bootstrap)->bootstrap_clients_lock);
    {
      struct np_bootstrap_node *bni = NULL;

      // find node in trie and update ttl value to latest timestamp
      if (np_ok == np_cupidtrie_find(&np_module(bootstrap)->bootstrap_clients,
                                     token_fp,
                                     &bni_data)) {
        bni              = (struct np_bootstrap_node *)*bni_data;
        bni->last_update = np_time_now();
        authz_result     = true;
        // Extract the signed random value of the token and set it as an
        // attribute to the own token of the context
        // doing this each time will ensure that changed random values will be
        // updated
        np_subject bt_server_fp = {0};

        assert(sizeof(bt_server_fp) == sizeof(token_fp));
        memcpy(bt_server_fp, token_fp, NP_FINGERPRINT_BYTES);

        np_generate_subject(&bt_server_fp,
                            NP_BOOTSTRAP_ATTRIBUTE_SRV,
                            strnlen(NP_BOOTSTRAP_ATTRIBUTE_SRV, 25));
        log_msg(LOG_INFO,
                token->uuid,
                "bootstrap server found in configuration, validation "
                "successful for node %s",
                np_id_str(token_fp_str, token_fp));

        struct np_data_conf *srv_conf = NULL;
        unsigned char       *srv_data = NULL;
        if (np_data_ok == np_get_token_attr_bin(token,
                                                (char *)bt_server_fp,
                                                &srv_conf,
                                                &srv_data)) {
          // Set the signed random value as an attribute to the context's own
          // token
          if (np_data_ok ==
              np_set_ident_attr_bin(
                  context,
                  NULL, // NULL will select the own identity via attribute cache
                  NP_ATTR_IDENTITY,
                  (char *)bt_server_fp,
                  srv_data,
                  srv_conf->data_size)) {
            log_msg(LOG_INFO,
                    token->uuid,
                    "updated bootstrap SRV record (%s) in own identity "
                    "configuration",
                    np_id_str(token_fp_str, token_fp));
          }
        }
      }
    }
    np_spinlock_unlock(&np_module(bootstrap)->bootstrap_clients_lock);
  }

  if (FLAG_CMP(np_module(bootstrap)->mode, BOOTSTRAP_SERVER)) {
    // the bootstrap server has already authenticated all clients, we just
    // repeat this here
    np_spinlock_lock(&np_module(bootstrap)->bootstrap_server_lock);
    {
      if (np_ok == np_cupidtrie_find(&np_module(bootstrap)->bootstrap_server,
                                     token_fp,
                                     &bni_data)) {
        struct np_bootstrap_node *bni = (struct np_bootstrap_node *)*bni_data;
        if (0 ==
            memcmp(bni->public_key, token->public_key, NP_PUBLIC_KEY_BYTES)) {
          authz_result = true;
          log_msg(LOG_INFO,
                  token->uuid,
                  "bootstrap client found in configuration, validation "
                  "successful for node %s",
                  np_id_str(token_fp_str, token_fp));
        } else {
          log_msg(LOG_INFO,
                  token->uuid,
                  "bootstrap client not found in configuration, validation "
                  "failed for node %s",
                  np_id_str(token_fp_str, token_fp));
        }
      }
    }
    np_spinlock_unlock(&np_module(bootstrap)->bootstrap_server_lock);
  }

  return (authz_result);
}

static bool _np_bootstrap_authenticate(np_context *ac, struct np_token *token) {
  np_ctx_cast(ac);

  bool connection_allowed = false;

  np_id token_fp = {0};
  char  token_fp_str[NP_FINGERPRINT_BYTES * 2 + 1];
  np_token_fingerprint(context, *token, false, &token_fp);

  if (FLAG_CMP(np_module(bootstrap)->mode, BOOTSTRAP_CLIENT)) {
    bool setup_listener = false;
    np_spinlock_lock(&np_module(bootstrap)->bootstrap_clients_lock);
    {
      uintptr_t *bni_data = NULL;
      if (np_ok == np_cupidtrie_find(&np_module(bootstrap)->bootstrap_clients,
                                     token_fp,
                                     &bni_data)) {
        struct np_bootstrap_node *bootstrap_info =
            (struct np_bootstrap_node *)*bni_data;
        if (bootstrap_info->last_update == 0.0) setup_listener = true;
        bootstrap_info->last_update = np_time_now();
        connection_allowed          = true;
        log_msg(
            LOG_INFO,
            token->uuid,
            "bootstrap server identified and validation successful for node %s",
            np_id_str(token_fp_str, token_fp));
      } else {
        // Use map-reduce framework to find and validate bootstrap SRV entry
        struct np_map_reduce_s mr = {
            .cmp               = _np_compare_bootstrap_node,
            .map               = _np_bootstrap_map_select_node,
            .map_args.kv_pairs = NULL,
            .map_args.io       = token,
            .map_result        = sll_init_part(void_ptr),
            .reduce            = _np_bootstrap_reduce_verify_signature,
            .reduce_args.io    = token,
            .reduce_result     = NULL,
        };

        // Execute map-reduce on cupidtrie contents
        np_cupidtrie_map_reduce(&np_module(bootstrap)->bootstrap_clients, &mr);

        // Check if authentication was successful
        if (mr.reduce_result != NULL) {
          log_msg(LOG_INFO,
                  token->uuid,
                  "SRV signature validation successful for node %s",
                  np_id_str(token_fp_str, token_fp));
          connection_allowed = true;
        } else {
          log_msg(LOG_WARNING,
                  token->uuid,
                  "No SRV attribute found in token or no matching bootstrap "
                  "node for authentication");
        }
      }
    }
    np_spinlock_unlock(&np_module(bootstrap)->bootstrap_clients_lock);

    if (setup_listener) {
      np_subject bt_subject = {0};
      assert(sizeof(bt_subject) == sizeof(token_fp));
      memcpy(bt_subject, token_fp, NP_FINGERPRINT_BYTES);
      np_generate_subject(&bt_subject,
                          NP_BOOTSTRAP_SUBJECT,
                          strnlen(NP_BOOTSTRAP_SUBJECT, 31));

      struct np_mx_properties prop = np_get_mx_properties(context, bt_subject);
      prop.role                    = NP_MX_CONSUMER;
      prop.ackmode                 = NP_MX_ACK_NONE;
      prop.audience_type           = NP_MX_AUD_VIRTUAL;
      prop.intent_ttl              = 1800;
      prop.intent_update_after     = 60;
      prop.cache_size              = 1;

      np_set_mx_properties(context, bt_subject, prop);
      np_set_mx_authorize_cb(context, bt_subject, _np_bootstrap_authorize);
    }
  }

  if (FLAG_CMP(np_module(bootstrap)->mode, BOOTSTRAP_SERVER)) {
    np_spinlock_lock(&np_module(bootstrap)->bootstrap_server_lock);
    {
      uintptr_t *bni_data = NULL;
      if (np_ok == np_cupidtrie_find(&np_module(bootstrap)->bootstrap_server,
                                     token_fp,
                                     &bni_data)) {
        struct np_bootstrap_node *bni = (struct np_bootstrap_node *)*bni_data;
        if (0 ==
            memcmp(bni->public_key, token->public_key, NP_PUBLIC_KEY_BYTES)) {
          connection_allowed = true;
          bni->last_update   = np_time_now();
          log_msg(LOG_INFO,
                  token->uuid,
                  "bootstrap client identified by public key and validation "
                  "successful for node %s",
                  np_id_str(token_fp_str, token_fp));
        }
      } else {
        log_msg(LOG_INFO,
                token->uuid,
                "bootstrap client not found in configuration, validation "
                "failed for node %s",
                np_id_str(token_fp_str, token_fp));
      }
    }
    np_spinlock_unlock(&np_module(bootstrap)->bootstrap_server_lock);
  }
  return (connection_allowed);
}

// map function to inspect outdated bootstrap node entries
static bool _np_find_outdated(struct np_map_reduce_s *mr, const void *element) {
  np_tree_elem_t *now_elem = np_tree_find_str(mr->map_args.kv_pairs, "now");
  assert(now_elem != NULL);

  double                    now = now_elem->val.value.d;
  struct np_bootstrap_node *bn  = (struct np_bootstrap_node *)element;

  // only select elements that have expired values
  if (bn->last_update < (now - NP_BOOTSTRAP_REACHABLE_CHECK_INTERVAL *
                                   MISC_REJOIN_BOOTSTRAP_INTERVAL_SEC)) {
    sll_append(void_ptr, mr->map_result, (void_ptr)element);
  }
  return true;
}

// map function to inspect all bootstrap node entries
static bool _np_find_all(struct np_map_reduce_s *mr, const void *element) {
  sll_append(void_ptr, mr->map_result, (void_ptr)element);
  return true;
}

// reduce function when inspecting nodes with timeout
static bool _np_handle_timeout(struct np_map_reduce_s *mr,
                               const void             *element) {
  // re-join the bootstrap node because it is not reachable via virtual
  // subjects anymore
  struct np_bootstrap_node *bn = (struct np_bootstrap_node *)element;
  np_join(mr->reduce_args.io, bn->address);
  return true;
}

// reduce function when shutdown signal arrives (server)
static bool _np_handle_shutdown_server(NP_UNUSED struct np_map_reduce_s *mr,
                                       NP_UNUSED const void *element) {
  // NOOP?
  return true;
}

// reduce function when shutdown signal arrives (client)
static bool _np_handle_shutdown_client(struct np_map_reduce_s *mr,
                                       const void             *element) {
  np_ctx_cast(mr->reduce_args.io);

  np_module_var(bootstrap);

  struct np_bootstrap_node *node  = (struct np_bootstrap_node *)element;
  uintptr_t                *dummy = NULL;
  if (np_ok == np_cupidtrie_delete(&_module->bootstrap_clients,
                                   node->fingerprint,
                                   &dummy)) {
    struct np_bootstrap_node *bni = (struct np_bootstrap_node *)*dummy;
    free(bni);
    // disable subscription to heartbeat events done in regular cleanup
    // functions
  }

  return true;
}

// cron function checking for outdated entries
static bool _np_bootstrap_reconnect(np_state_t               *context,
                                    NP_UNUSED np_util_event_t args) {

  if (!np_module_initiated(bootstrap)) {
    return true;
  }

  np_spinlock_lock(&np_module(bootstrap)->bootstrap_clients_lock);
  {
    // cmp -> visit all elements in trie
    // map -> find all bootstrap nodes which have outdated ttl value
    // reduce -> send join new message to these nodes
    struct np_map_reduce_s mr = {
        .cmp               = _np_compare_bootstrap_node,
        .map               = _np_find_outdated,
        .map_args.kv_pairs = np_tree_create(),
        .map_args.io       = NULL,
        .map_result        = sll_init_part(void_ptr),
        .reduce            = _np_handle_timeout,
        .reduce_args.io    = context,
        .reduce_result     = NULL,
    };
    np_tree_insert_str(mr.map_args.kv_pairs,
                       "now",
                       np_treeval_new_d(np_time_now()));

    np_cupidtrie_map_reduce(&np_module(bootstrap)->bootstrap_clients, &mr);
  }
  np_spinlock_unlock(&np_module(bootstrap)->bootstrap_clients_lock);

  return true;
}

// reduce function when loading keystore identities
static bool _np_handle_load_identity(struct np_map_reduce_s *mr,
                                     const void             *element) {
  np_ctx_cast(mr->map_args.io);
  struct np_token *new_identity = (struct np_token *)element;
  np_bootstrap_add(mr->map_args.io, np_module(bootstrap)->mode, *new_identity);
  return true;
}

static void _np_bootstrap_destroy(void *ac) {

  np_ctx_cast(ac);

  if (np_module_initiated(bootstrap)) {

    np_module_var(bootstrap);

    if (FLAG_CMP(_module->mode, BOOTSTRAP_CLIENT)) {
      np_spinlock_lock(&np_module(bootstrap)->bootstrap_clients_lock);
      {
        // cmp -> visit all elements in trie
        // map -> find all bootstrap nodes
        // reduce -> remove the entries from the trie
        struct np_map_reduce_s mr = {
            .cmp               = _np_compare_bootstrap_node,
            .map               = _np_find_all,
            .map_args.kv_pairs = NULL,
            .map_args.io       = NULL,
            .map_result        = sll_init_part(void_ptr),
            .reduce            = _np_handle_shutdown_client,
            .reduce_args.io    = context,
            .reduce_result     = NULL,
        };
        np_cupidtrie_map_reduce(&np_module(bootstrap)->bootstrap_clients, &mr);
        np_cupidtrie_free(&_module->bootstrap_clients);
      }
      np_spinlock_unlock(&np_module(bootstrap)->bootstrap_clients_lock);
    }

    if (FLAG_CMP(_module->mode, BOOTSTRAP_SERVER)) {
      np_spinlock_lock(&np_module(bootstrap)->bootstrap_server_lock);
      {
        // cmp -> visit all elements in trie
        // map -> find all bootstrap nodes
        // reduce -> remove the entries from the trie
        struct np_map_reduce_s mr = {
            .cmp               = _np_compare_bootstrap_node,
            .map               = _np_find_all,
            .map_args.kv_pairs = NULL,
            .map_args.io       = NULL,
            .map_result        = sll_init_part(void_ptr),
            .reduce            = _np_handle_shutdown_server,
            .reduce_args.io    = context,
            .reduce_result     = NULL,
        };
        np_cupidtrie_map_reduce(&np_module(bootstrap)->bootstrap_server, &mr);
        np_cupidtrie_free(&_module->bootstrap_server);
      }
      np_spinlock_unlock(&np_module(bootstrap)->bootstrap_server_lock);
    }

    TSP_DESTROY(_module->bootstrap_clients);
    TSP_DESTROY(_module->bootstrap_server);

    np_module_free(bootstrap);
  }
}

enum np_return np_bootstrap_init(np_context                    *ac,
                                 const enum np_bootstrap_opmode mode,
                                 const np_id                    keystore_id,
                                 struct np_token               *identity) {
  enum np_return ret = np_operation_failed;
  np_ctx_cast(ac);

  char error_string[256];

  // only accept single setups, either bootstrap server or client
  if (FLAG_CMP(mode, BOOTSTRAP_BOTH)) return np_invalid_argument;
  // no identity, no usage of bootstrap node
  if (identity == NULL) return np_invalid_argument;

  if (!np_module_initiated(bootstrap)) {
    np_module_malloc(bootstrap);

    TSP_INIT(_module->bootstrap_clients);
    np_spinlock_lock(&np_module(bootstrap)->bootstrap_clients_lock);
    {
      _module->bootstrap_clients.key_length       = NP_FINGERPRINT_BYTES;
      _module->bootstrap_clients.tree             = NULL;
      _module->bootstrap_clients.alloc_key_memory = false;
    }
    np_spinlock_unlock(&np_module(bootstrap)->bootstrap_clients_lock);

    TSP_INIT(_module->bootstrap_server);
    np_spinlock_lock(&np_module(bootstrap)->bootstrap_server_lock);
    {
      _module->bootstrap_server.key_length       = NP_FINGERPRINT_BYTES;
      _module->bootstrap_server.tree             = NULL;
      _module->bootstrap_server.alloc_key_memory = false;
    }
    np_spinlock_unlock(&np_module(bootstrap)->bootstrap_server_lock);

    np_set_authenticate_cb(ac, _np_bootstrap_authenticate);
    np_add_shutdown_cb(context, _np_bootstrap_destroy);
  }

  if (FLAG_CMP(mode, BOOTSTRAP_CLIENT)) {

    np_module(bootstrap)->mode |= BOOTSTRAP_CLIENT;

    assert(sizeof(np_module(bootstrap)->keystore_client_id) ==
           sizeof(keystore_id));
    memcpy(np_module(bootstrap)->keystore_client_id,
           keystore_id,
           NP_FINGERPRINT_BYTES);

    np_jobqueue_submit_event_periodic(context,
                                      NP_PRIORITY_LOWEST,
                                      NP_BOOTSTRAP_REACHABLE_CHECK_INTERVAL,
                                      NP_BOOTSTRAP_REACHABLE_CHECK_INTERVAL,
                                      _np_bootstrap_reconnect,
                                      "_np_bootstrap_reconnect");
    ret = np_ok;
  }

  np_crypto_t crypto = {0};
  randombytes_buf(&crypto, sizeof(np_crypto_t));

  if (FLAG_CMP(mode, BOOTSTRAP_SERVER)) {

    np_module(bootstrap)->mode |= BOOTSTRAP_SERVER;

    // TODO: setup own data structure
    assert(sizeof(np_module(bootstrap)->keystore_server_id) ==
           sizeof(keystore_id));
    memcpy(np_module(bootstrap)->keystore_server_id,
           keystore_id,
           NP_FINGERPRINT_BYTES);

    // setup bootstrap subject and virtual message exchange
    np_node_fingerprint(context, &np_module(bootstrap)->self.fingerprint);
    np_subject bt_subject = {0};
    assert(sizeof(bt_subject) ==
           sizeof(np_module(bootstrap)->self.fingerprint));
    memcpy(bt_subject,
           np_module(bootstrap)->self.fingerprint,
           NP_FINGERPRINT_BYTES);
    np_generate_subject(&bt_subject,
                        NP_BOOTSTRAP_SUBJECT,
                        strnlen(NP_BOOTSTRAP_SUBJECT, 31));

    struct np_mx_properties prop = np_get_mx_properties(context, bt_subject);
    prop.role                    = NP_MX_PROVIDER;
    prop.ackmode                 = NP_MX_ACK_NONE;
    prop.audience_type           = NP_MX_AUD_VIRTUAL;
    prop.intent_ttl              = 1800;
    prop.intent_update_after     = NP_BOOTSTRAP_REACHABLE_CHECK_INTERVAL;
    prop.cache_size              = 1;

    np_set_mx_properties(context, bt_subject, prop);
    np_set_mx_authorize_cb(context, bt_subject, _np_bootstrap_authorize);

    // add SRV to the mx intent and generate signature for the random bytes
    np_subject bt_attribute = {0};
    assert(sizeof(bt_attribute) ==
           sizeof(np_module(bootstrap)->self.fingerprint));
    memcpy(bt_attribute,
           np_module(bootstrap)->self.fingerprint,
           NP_FINGERPRINT_BYTES);
    np_generate_subject(&bt_attribute,
                        NP_BOOTSTRAP_ATTRIBUTE_SRV,
                        strnlen(NP_BOOTSTRAP_ATTRIBUTE_SRV, 25));

    randombytes_buf(np_module(bootstrap)->self.signed_random,
                    NP_FINGERPRINT_BYTES);
    unsigned char *signature_buffer =
        (unsigned char *)(np_module(bootstrap)->self.signed_random +
                          NP_FINGERPRINT_BYTES);

    np_cryptofactory_by_secret(context, &crypto, identity->secret_key);
    np_crypto_generate_signature(&crypto,
                                 signature_buffer,
                                 np_module(bootstrap)->self.signed_random,
                                 NP_FINGERPRINT_BYTES);

    if (np_data_ok !=
        np_set_mxp_attr_bin(context,
                            bt_subject,
                            NP_ATTR_INTENT,
                            (char *)bt_attribute,
                            np_module(bootstrap)->self.signed_random,
                            NP_FINGERPRINT_BYTES + NP_SIGNATURE_BYTES)) {
      strncpy(error_string,
              "could not store signed random value in intent",
              256);
      goto __np_log_error;
    }

    // extract node join address and add it as an attribute to the identity
    char node_address[256] = {0};
    if (np_ok != np_get_address(context, node_address, 256)) {
      strncpy(error_string,
              "could not get physical node address from context",
              256);
      goto __np_log_error;
    }
    if (np_data_ok !=
        np_set_ident_attr_bin(context,
                              identity,
                              NP_ATTR_IDENTITY,
                              (char *)NP_BOOTSTRAP_ATTRIBUTE_ADDRESS,
                              (unsigned char *)node_address,
                              strnlen(node_address, 256))) {
      strncpy(error_string,
              "could not set physical node address to identity",
              256);
      goto __np_log_error;
    }

    if (np_ok != np_sign_identity(context, identity, true)) {
      strncpy(
          error_string,
          "could not update own signature after changing identity attributes",
          256);
      goto __np_log_error;
    }

    ret = np_ok;
  }

  // load digital identities from keystore into bootstrap memory
  struct np_map_reduce_s mr = {.cmp         = NULL,
                               .map         = NULL,
                               .map_args.io = context,
                               .reduce      = _np_handle_load_identity};
  np_keystore_mapreduce(context, keystore_id, &mr);

__np_log_error:
  if (ret == np_operation_failed) log_msg(LOG_ERROR, NULL, "%s", error_string);

  randombytes_buf(&crypto, sizeof(np_crypto_t));
  return ret;
}

void np_bootstrap_add(np_context              *ac,
                      enum np_bootstrap_opmode op_mode,
                      const struct np_token    client_identity) {
  np_ctx_cast(ac);

  np_id identity_fp = {0};
  np_token_fingerprint(context, client_identity, false, &identity_fp);

  struct np_bootstrap_node *bootstrap_info =
      calloc(1, sizeof(struct np_bootstrap_node));

  assert(sizeof(identity_fp) == sizeof(bootstrap_info->fingerprint));
  memcpy(bootstrap_info->fingerprint, identity_fp, NP_FINGERPRINT_BYTES);

  assert(sizeof(bootstrap_info->public_key) ==
         sizeof(client_identity.public_key));
  memcpy(bootstrap_info->public_key,
         client_identity.public_key,
         NP_PUBLIC_KEY_BYTES);
  bootstrap_info->last_update = 0.0;

  uintptr_t *bni = NULL;

  if (FLAG_CMP(op_mode, BOOTSTRAP_SERVER)) {
    np_spinlock_lock(&np_module(bootstrap)->bootstrap_server_lock);

    if (np_ok == np_cupidtrie_insert(&np_module(bootstrap)->bootstrap_server,
                                     (uint8_t *)&bootstrap_info->fingerprint,
                                     &bni)) {
      *bni = (uintptr_t)bootstrap_info;
    } else {
      free(bootstrap_info);
    }
    np_spinlock_unlock(&np_module(bootstrap)->bootstrap_server_lock);
  }

  if (FLAG_CMP(op_mode, BOOTSTRAP_CLIENT)) {
    np_spinlock_lock(&np_module(bootstrap)->bootstrap_clients_lock);
    {
      struct np_data_conf  addr_conf     = {0};
      struct np_data_conf *addr_conf_ptr = &addr_conf;
      unsigned char       *addr_data     = NULL;
      if (np_data_ok ==
          np_get_token_attr_bin(&client_identity,
                                (char *)NP_BOOTSTRAP_ATTRIBUTE_ADDRESS,
                                &addr_conf_ptr,
                                &addr_data)) {
        strncpy(bootstrap_info->address,
                (char *)addr_data,
                addr_conf.data_size);

        if (np_ok ==
            np_cupidtrie_insert(&np_module(bootstrap)->bootstrap_clients,
                                (uint8_t *)&bootstrap_info->fingerprint,
                                &bni)) {
          *bni = (uintptr_t)bootstrap_info;
          np_join(
              context,
              (char *)addr_data); // listener setup is done in authn callback
        } else {
          free(bootstrap_info);
        }
      }
    }
    np_spinlock_unlock(&np_module(bootstrap)->bootstrap_clients_lock);
  }

  np_keystore_store_identity(context,
                             np_module(bootstrap)->keystore_client_id,
                             &client_identity);
}

void np_bootstrap_remove(np_context              *ac,
                         enum np_bootstrap_opmode op_mode,
                         const np_id              identity_fp) {
  np_ctx_cast(ac);

  if (FLAG_CMP(op_mode, BOOTSTRAP_SERVER)) {
    np_spinlock_lock(&np_module(bootstrap)->bootstrap_server_lock);
    {
      // stop client listener
      uintptr_t *data_ptr = NULL;
      if (np_ok == np_cupidtrie_delete(&np_module(bootstrap)->bootstrap_server,
                                       (uint8_t *)identity_fp,
                                       &data_ptr)) {
        // struct np_bootstrap_node *data = (struct np_bootstrap_node
        // *)*data_ptr;
        // TODO: deny authentication if connected
        // TODO: refresh signed random value
      }
    }
    np_spinlock_unlock(&np_module(bootstrap)->bootstrap_server_lock);
  }

  if (FLAG_CMP(op_mode, BOOTSTRAP_CLIENT)) {
    np_spinlock_lock(&np_module(bootstrap)->bootstrap_clients_lock);
    {
      uintptr_t *data_ptr = NULL;
      if (np_ok == np_cupidtrie_delete(&np_module(bootstrap)->bootstrap_clients,
                                       (uint8_t *)identity_fp,
                                       &data_ptr)) {
        np_subject bt_subject = {0};
        memcpy(bt_subject, identity_fp, NP_FINGERPRINT_BYTES);
        np_generate_subject(&bt_subject,
                            NP_BOOTSTRAP_SUBJECT,
                            strnlen(NP_BOOTSTRAP_SUBJECT, 31));
        np_mx_properties_disable(context, bt_subject);
      }
    }
    np_spinlock_unlock(&np_module(bootstrap)->bootstrap_clients_lock);
  }
  np_keystore_remove_identity(context,
                              np_module(bootstrap)->keystore_client_id,
                              identity_fp);
}
