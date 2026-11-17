//
// SPDX-FileCopyrightText: 2016-2027 by pi-lar GmbH
// SPDX-License-Identifier: OSL-3.0
//

/**
 * Neuropil keystore management CLI
 *
 * The implementation of the keystore management functions allows a user to
 * manage several keystores, each containing multiple identities (np_token).
 * Each keystore is located in a different directory, and the user can switch
 * between the different keystores by specifying the directory and the keystore
 * ID. The keystore ID is a unique identifier for each keystore, and it is used
 * to as an additional security measure for encrypting and decrypting the
 * keystore contents. The main idea here is to receive the keystore ID e.g. from
 * the network, so that you can make sure your node is running in a trusted
 * environment.
 *
 * The user can add, remove and list identities stored in the keystore,
 * afterwards the keystore can be copied to other instances or applications to
 * serve as a baseline for authentication and authorization.
 *
 * Note that writing out the keystore to disk only happens after the program as
 * ended. This is due to the fact that implementation is not "running" a full
 * Neuropil node in the background, but only creates a np_context to allow using
 * digital identities.
 *
 * Usage of the keystore functionality is not limited to keep a list of trusted
 * identities. You can use different keytores for different purposes:
 * A keystore for your own identities, which you can use to sign messages and
 * verify your identity.
 * A keystore for trusted identities, which you can use to verify the identity
 * of other nodes.
 * A keystore for revoked identities, which you can use to keep track of
 * identities that are no longer trusted.
 * A keystore for temporary identities, which you can use to test new
 * identities or to keep track of identities that are only valid for a short
 * period of time.
 * A keystore for specific groups, which you can use to limit access to
 * certain identities to a specific purposes of nodes.
 *
 * Probably you'll find more use cases for the keystore functionality, but the
 * main idea is to provide a flexible and secure way to manage identities in the
 * Neuropil network.
 */
#include <assert.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "neuropil.h"
#include "neuropil_cli_helper.c"

#include "identity/np_identity.h"
#include "identity/np_keystore.h"
#include "util/np_mapreduce.h"

#include "np_legacy.h"

static np_id _authnz_keystore_id;

void _print_menu() {
  char tmp_kid[NP_FINGERPRINT_BYTES * 2 + 1] = {0};
  _np_print_formatted(PRINT_INFO, HEADER, "Neuropil KeyStore Management");
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "Directory: %s",
                      _current_working_directory);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "KS-ID: %s",
                      np_id_str(tmp_kid, _authnz_keystore_id));
  _np_print_formatted(PRINT_INFO,
                      MENUOPTION,
                      "1. Initialize/Open KeyStore in a directory");
  _np_print_formatted(PRINT_INFO, MENUOPTION, "2. Add a Token to the KeyStore");
  _np_print_formatted(PRINT_INFO,
                      MENUOPTION,
                      "3. Remove a Token from the KeyStore");
  _np_print_formatted(PRINT_INFO,
                      MENUOPTION,
                      "4. List token from the KeyStore");
  _np_print_formatted(PRINT_INFO, MENUOPTION, "5. Switch KeyStore ID");
  _np_print_formatted(PRINT_INFO, MENUOPTION, "6. Switch Directory");
  _np_print_formatted(PRINT_INFO, MENUOPTION, "7. Exit");
}

void _handle_switch_keystore_id(np_context *context) {

  _np_print_formatted(PRINT_INFO, INPUT, "%s", "Enter new KeyStore ID to use");
  char input[256] = {0};
  fgets(input, sizeof(input), stdin);
  size_t input_len = strcspn(input, "\n");
  input[input_len] = 0; // Remove newline

  np_get_id(&_authnz_keystore_id, input, input_len);
}

void _handle_init_keystore(np_context *context) {
  np_id passphrase = {0};
  if (np_ok != _get_passphrase_input(&passphrase)) {
    return;
  }

  _np_print_formatted(PRINT_INFO, TEXT, "Initializing keystore...");
  if (np_ok == np_keystore_init(context,
                                _authnz_keystore_id,
                                _current_working_directory,
                                passphrase)) {
    _np_print_formatted(PRINT_SUCCESS,
                        TEXT,
                        "Keystore initialized successfully.");
  } else {
    _np_print_formatted(PRINT_ERROR, TEXT_BR, "Error initializing keystore.");
  }

  _np_print_formatted(PRINT_INFO, TEXT, "Loading identities from keystore...");
  if (np_ok == np_keystore_load_identities(context, _authnz_keystore_id)) {
    _np_print_formatted(PRINT_SUCCESS,
                        TEXT,
                        "Keystore loaded existing identities successfully.");
  } else {
    _np_print_formatted(PRINT_ERROR,
                        TEXT_BR,
                        "Error loading identities, see log file for details");
  }
}

void _handle_add_token(np_context *context) {
  // Load an identity to store in keystore
  np_id           check_identity_fp = {0};
  struct np_token identity_to_store = {0};

  char fp_directory[PATH_MAX];
  if (np_ok != _np_get_working_directory(context, fp_directory)) {
    return;
  };

  _np_print_formatted(PRINT_INFO,
                      INPUT,
                      "Enter token fingerprint (hex format) to store");
  char fp_input[NP_FINGERPRINT_BYTES * 2 + 2];
  fgets(fp_input, sizeof(fp_input), stdin);
  if (np_ok != _np_check_fingerprint_format(fp_input)) {
    return;
  }

  // Convert hex string to np_id
  np_str_id(&check_identity_fp, fp_input);

  // Get passphrase for identity to load
  np_id id_passphrase = {0};
  _get_passphrase_input(&id_passphrase);

  // Load the identity
  if (np_ok != np_identity_load_token(context,
                                      fp_directory,
                                      check_identity_fp,
                                      id_passphrase,
                                      &identity_to_store)) {
    _np_print_formatted(PRINT_ERROR, TEXT, "Error loading identity token.");
    return;
  }

  // Store in keystore
  if (np_ok == np_keystore_store_identity(context,
                                          _authnz_keystore_id,
                                          &identity_to_store)) {
    _np_print_formatted(PRINT_SUCCESS,
                        TEXT,
                        "Identity stored in keystore successfully.");
  } else {
    _np_print_formatted(PRINT_ERROR,
                        TEXT,
                        "Error storing identity in keystore.");
  }
}

void _handle_remove_token(np_context *context) {
  // Load an identity to store in keystore
  np_id           check_identity_fp  = {0};
  struct np_token identity_to_remove = {0};

  _np_print_formatted(PRINT_INFO,
                      INPUT,
                      "Enter token fingerprint (hex format) to remove");
  char fp_input[NP_FINGERPRINT_BYTES * 2 + 2];
  fgets(fp_input, sizeof(fp_input), stdin);

  if (np_ok != _np_check_fingerprint_format(fp_input)) {
    return;
  }
  // Convert hex string to np_id
  np_str_id(&check_identity_fp, fp_input);

  // Remove from keystore
  if (np_ok == np_keystore_remove_identity(context,
                                           _authnz_keystore_id,
                                           check_identity_fp)) {
    _np_print_formatted(PRINT_SUCCESS,
                        TEXT,
                        "Identity removed from keystore successfully.");
  } else {
    _np_print_formatted(PRINT_ERROR,
                        TEXT,
                        "Error removing identity from keystore.");
  }
}

bool __print_token_info(struct np_map_reduce_s *mr_struct, const void *token) {

  struct np_token *current_token = (struct np_token *)token;
  np_id            fingerprint   = {0};
  char             fingerprint_str[NP_FINGERPRINT_BYTES * 2 + 1] = {0};
  np_token_fingerprint(mr_struct->map_args.io,
                       *current_token,
                       false,
                       &fingerprint);
  np_id_str(fingerprint_str, fingerprint);
  char uuid_str[NP_UUID_BYTES * 2 + 1] = {0};
  sodium_bin2hex(uuid_str,
                 NP_UUID_BYTES * 2 + 1,
                 (unsigned char *)current_token->uuid,
                 NP_UUID_BYTES);
  char           expires_str[30] = {0};
  struct timeval tv              = {0};
  tv.tv_sec                      = (long)current_token->expires_at;
  struct tm *tm_info             = gmtime(&tv.tv_sec);
  if (current_token->expires_at - _np_time_now(mr_struct->map_args.io) < 0) {
    strftime(expires_str,
             sizeof(expires_str),
             ANSI_COLOR_RED "%Y-%m-%d %H:%M:%S" ANSI_COLOR_RESET,
             tm_info);
  } else if (current_token->expires_at - _np_time_now(mr_struct->map_args.io) <
             604800) {
    // Less than 1 week remaining
    strftime(expires_str,
             sizeof(expires_str),
             ANSI_COLOR_YELLOW "%Y-%m-%d %H:%M:%S" ANSI_COLOR_RESET,
             tm_info);
  } else {
    strftime(expires_str, sizeof(expires_str), "%Y-%m-%d %H:%M:%S", tm_info);
  }
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%-64s | %-32s | %-32s | %-32s",
                      fingerprint_str,
                      uuid_str,
                      ((struct np_token *)token)->subject,
                      expires_str);

  return true;
}

void _handle_list_token(np_context *context) {

  struct np_map_reduce_s mr = {.cmp           = NULL,
                               .map           = NULL,
                               .map_result    = sll_init_part(void_ptr),
                               .map_args.io   = context,
                               .reduce        = __print_token_info,
                               .reduce_result = NULL};
  _np_print_formatted(PRINT_INFO, HEADER, "List of identities in keystore");
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      ANSI_COLOR_BOLD
                      "%-64s | %-32s | %-32s | %-32s" ANSI_COLOR_RESET,
                      "Fingerprint",
                      "UUID",
                      "Subject",
                      "Expires at");
  np_keystore_mapreduce(context, _authnz_keystore_id, &mr);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      ANSI_COLOR_BOLD "%-d %-169s" ANSI_COLOR_RESET,
                      mr.map_result->size,
                      "records found in keystore");
  sll_free(void_ptr, mr.map_result);
}

int main(void) {

  // get current working directory
  getcwd(_current_working_directory, sizeof(_current_working_directory));

  // setup default context
  struct np_settings cfg;
  np_default_settings(&cfg);
  cfg.log_level = LOG_INFO | LOG_ERROR | LOG_WARNING | LOG_DEBUG | LOG_MISC;
  strncpy(cfg.log_file, "neuropil_keystore.log", 255);
  np_context *context = np_new_context(&cfg);

  int choice;
  do {
    _print_menu();

    _np_print_formatted(PRINT_INFO, INPUT, "Enter your choice (1-7)");
    char input[3];
    fgets(input, sizeof(input), stdin);
    choice = atoi(input);

    switch (choice) {
    case 1:
      _handle_init_keystore(context);
      break;
    case 2:
      _handle_add_token(context);
      break;
    case 3:
      _handle_remove_token(context);
      break;
    case 4:
      _handle_list_token(context);
      break;
    case 5:
      _handle_switch_keystore_id(context);
      break;
    case 6:
      _np_switch_current_working_directory(context);
      break;
    case 7:
      _np_print_formatted(PRINT_INFO, TEXT_BR, "Exiting program");
      break;
    default:
      _np_print_formatted(PRINT_WARNING, TEXT_BR, "Invalid choice ....");
      break;
    }
  } while (choice < 7 && choice > 0);

  np_destroy(context, true);
  return 0;
}
