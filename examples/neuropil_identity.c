//
// SPDX-FileCopyrightText: 2016-2027 by pi-lar GmbH
// SPDX-License-Identifier: OSL-3.0
//

/**
 * Neuropil Identity Management CLI
 *
 * The neuropil-identity command-line-interface equips the user with a set of
 * function to create, load and manage his digital identities (np_token). In
 * addition, the user can sign other identities and switch between different
 * working directories. The identities are stored encrypted on the disk to
 * prevent unauthorized access to their attributes and to minimize the
 * associated privacy risks of collusion. The CLI is rather a simple and
 * straightforward implementation of the identity management functions, and it
 * is interface for managing digital identities in the Neuropil network.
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

#include "np_legacy.h"

#define MAX_INPUT_LENGTH 256

// global variables to hold some info
static bool            _private_key_available = false;
static struct np_token _local_identity        = {0};

void _print_menu() {
  _np_print_formatted(PRINT_INFO, HEADER, "Neuropil Identity Management");
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "Directory: %s",
                      _current_working_directory);
  _np_print_formatted(PRINT_INFO,
                      MENUOPTION,
                      "1. Load Secret Key and Digital Token");
  _np_print_formatted(PRINT_INFO,
                      MENUOPTION,
                      "2. Create Secret Key and Digital Token");
  _np_print_formatted(PRINT_INFO, MENUOPTION, "3. Sign Digital Token");
  _np_print_formatted(PRINT_INFO,
                      MENUOPTION,
                      "4. Export Digital Token to different directory");
  _np_print_formatted(PRINT_INFO, MENUOPTION, "5. Switch Directory");
  _np_print_formatted(PRINT_INFO, MENUOPTION, "6. Exit");
}

enum np_return _handle_sign_identity(np_context *context) {

  if (!_private_key_available) {
    _np_print_formatted(
        PRINT_ERROR,
        TEXT_BR,
        "Currently no private key available to sign other identities");
    return np_invalid_argument;
  }

  _np_print_formatted(PRINT_INFO, HEADER, "Sign Digital Token");

  _np_print_formatted(PRINT_INFO, INPUT, "Enter directory to load token from");
  char fp_directory[PATH_MAX];
  if (np_ok != _np_get_working_directory(context, fp_directory)) {
    return np_invalid_argument;
  };

  _np_print_formatted(PRINT_INFO,
                      INPUT,
                      "Enter token fingerprint (hex format) to sign");
  char fp_input[NP_FINGERPRINT_BYTES * 2 + 1];
  fgets(fp_input, sizeof(fp_input), stdin);

  if (np_ok != _np_check_fingerprint_format(fp_input)) {
    return np_invalid_argument;
  }
  // Convert hex string to np_id
  struct np_token identity_to_sign;
  np_id           check_identity_fp = {0};
  np_str_id(&check_identity_fp, fp_input);

  // Get passphrase for identity to load
  np_id passphrase = {0};
  _get_passphrase_input(&passphrase);

  // Load the identity
  if (np_ok != np_identity_load_token(context,
                                      fp_directory,
                                      check_identity_fp,
                                      passphrase,
                                      &identity_to_sign)) {
    _np_print_formatted(PRINT_ERROR, TEXT, "Error loading identity token");
    return np_operation_failed;
  }

  if (np_ok != np_sign_identity(context, &identity_to_sign, false)) {
    _np_print_formatted(PRINT_ERROR, TEXT, "Additional token signature failed");
    return np_operation_failed;
  }

  // Save the identity
  if (np_ok != np_identity_save_token(context,
                                      fp_directory,
                                      passphrase,
                                      &identity_to_sign)) {
    _np_print_formatted(PRINT_ERROR,
                        TEXT,
                        "Error saving signed identity token");
    return np_operation_failed;
  }

  return np_ok;
}

enum np_return _handle_load_identity(np_context *context) {
  _np_print_formatted(PRINT_INFO, HEADER, "Load Secret Key and Digital Token");

  // Get passphrase for encryption
  np_id passphrase = {0};
  _get_passphrase_input(&passphrase);

  _local_identity   = np_new_identity(context, 0.0, NULL);
  np_id identity_fp = {0};

  // Save the secret key with the correct identifier
  if (np_ok != np_identity_load_secretkey(context,
                                          _current_working_directory,
                                          &identity_fp,
                                          passphrase,
                                          &_local_identity)) {
    _np_print_formatted(PRINT_ERROR, TEXT, "Error loading secret key!");
    return np_invalid_argument;
  }

  // Save the identity token
  if (np_ok != np_identity_load_token(context,
                                      _current_working_directory,
                                      identity_fp,
                                      passphrase,
                                      &_local_identity)) {
    _np_print_formatted(PRINT_ERROR, TEXT, "Error loading identity token!");
    return np_invalid_argument;
  }

  _np_print_formatted(PRINT_SUCCESS,
                      TEXT,
                      "Secret key and token loaded successfully!");
  char fp_str[65] = {0};
  np_id_str(fp_str, identity_fp);
  _np_print_formatted(PRINT_INFO, TEXT, "Token fingerprint is %s", fp_str);

  if (np_ok != np_use_identity(context, _local_identity)) {
    _np_print_formatted(PRINT_ERROR,
                        TEXT,
                        "Cannot use digital identity in current context");
    return np_invalid_operation;
  }
  _private_key_available = true;

  return np_ok;
}

enum np_return _get_token_details_from_cli(np_context      *context,
                                           struct np_token *token) {
  char   input[MAX_INPUT_LENGTH];
  size_t input_size = 0;

  _np_print_formatted(PRINT_INFO, HEADER, "Please enter your token details");

  _np_print_formatted(PRINT_INFO, INPUT, "Subject (email, username, etc.)");
  fgets(input, sizeof(token->subject), stdin);
  input_size        = strcspn(input, "\n");
  input[input_size] = 0; // Remove newline
  if (input_size == 0) return np_invalid_argument;

  strncpy(token->subject, input, input_size);
  token->subject[input_size] = '\0';
  memset(input, 0, MAX_INPUT_LENGTH);

  _np_print_formatted(PRINT_INFO, INPUT, "Realm (own group/organization)");
  fgets(input, sizeof(input), stdin);
  input_size        = strcspn(input, "\n");
  input[input_size] = 0; // Remove newline
  if (input_size > 0) {
    np_get_id(&token->realm, input, input_size);
    memset(input, 0, MAX_INPUT_LENGTH);
  }

  _np_print_formatted(PRINT_INFO, INPUT, "Audience (peer group/organization)");
  fgets(input, sizeof(input), stdin);
  input_size        = strcspn(input, "\n");
  input[input_size] = 0; // Remove newline
  if (input_size > 0) {
    np_get_id(&token->audience, input, input_size);
    memset(input, 0, MAX_INPUT_LENGTH);
  }

  _np_print_formatted(PRINT_INFO,
                      INPUT,
                      "Expiry time in days (default 7 days)");
  fgets(input, 5, stdin);
  int days = atoi(input);
  if (days <= 0) days = 7;
  token->expires_at = np_time_now() + (86400 * days);

  _np_print_formatted(PRINT_INFO,
                      INPUT,
                      "Not valid before in days (default 0)");
  fgets(input, 4, stdin);
  days = atoi(input);
  if (days < 0) days = 0;
  token->not_before = np_time_now() + (86400 * days);

  return np_ok;
}

void _handle_create_identity(np_context *context) {

  _np_print_formatted(PRINT_INFO,
                      HEADER,
                      "Create Secret Key and Digital Token");

  // Get passphrase for encryption
  np_id passphrase = {0};
  if (np_ok != _get_passphrase_input(&passphrase)) {
    return;
  }

  // Create a new identity token
  _local_identity = np_new_identity(context, np_time_now() + 86400, NULL);

  // Get token details from CLI
  if (np_ok != _get_token_details_from_cli(context, &_local_identity)) {
    _np_print_formatted(PRINT_ERROR, TEXT, "Invalid data entered");
    return;
  }

  // use the identity in the current context
  if (np_ok != np_use_identity(context, _local_identity)) {
    _np_print_formatted(PRINT_ERROR, TEXT, "Cannot use new identity!");
    return;
  }
  _private_key_available = true;

  // Make sure the signature and fingerprint are up-to-date
  if (np_ok != np_sign_identity(context, &_local_identity, true)) {
    _np_print_formatted(PRINT_ERROR, TEXT, "Update of self-signature failed");
    return;
  }

  np_id identity_fp = {0};
  np_token_fingerprint(context, _local_identity, false, &identity_fp);

  _np_print_formatted(PRINT_INFO, HEADER, "Token details");
  _np_print_token_info(context, &_local_identity);

  // Save the secret key with the correct identifier
  if (np_ok != np_identity_save_secretkey(context,
                                          _current_working_directory,
                                          passphrase,
                                          &_local_identity)) {
    _np_print_formatted(PRINT_ERROR, TEXT, "Error saving digital token!");
    return;
  }

  // Save the identity token
  if (np_ok != np_identity_save_token(context,
                                      _current_working_directory,
                                      passphrase,
                                      &_local_identity)) {
    _np_print_formatted(PRINT_ERROR, TEXT, "Error saving identity token!");
    return;
  }

  _np_print_formatted(PRINT_SUCCESS,
                      TEXT,
                      "Secret key and token created and saved successfully!");
  char fp_str[65] = {0};
  np_id_str(fp_str, identity_fp);
  _np_print_formatted(PRINT_INFO, TEXT, "Token fingerprint: %s", fp_str);
}

void _handle_export_identity(np_context *context) {

  _np_print_formatted(PRINT_INFO, HEADER, "Exporting Digital Token");

  // Get passphrase for encryption
  np_id passphrase = {0};
  if (np_ok != _get_passphrase_input(&passphrase)) {
    return;
  }
  char export_directory[PATH_MAX];
  if (np_ok != _np_get_working_directory(context, export_directory)) {
    return;
  };

  // Save the identity token
  if (np_ok != np_identity_save_token(context,
                                      export_directory,
                                      passphrase,
                                      &_local_identity)) {
    _np_print_formatted(PRINT_ERROR, TEXT, "Error saving identity token!");
    return;
  }

  _np_print_formatted(PRINT_SUCCESS,
                      TEXT,
                      "Secret key and token created and saved successfully!");
}

int main(void) {

  // get current working directory
  getcwd(_current_working_directory, sizeof(_current_working_directory));

  // setup default context
  struct np_settings cfg;
  np_default_settings(&cfg);
  cfg.log_level = LOG_INFO | LOG_ERROR | LOG_WARNING | LOG_DEBUG | LOG_MISC;
  strncpy(cfg.log_file, "neuropil_identity.log", 255);
  np_context *context = np_new_context(&cfg);

  int choice;
  do {
    _print_menu();
    _np_print_formatted(PRINT_INFO, INPUT, "Enter your choice (1-5)");
    char input[3];
    fgets(input, sizeof(input), stdin);
    choice = atoi(input);

    switch (choice) {
    case 1:
      _handle_load_identity(context);
      break;
    case 2:
      _handle_create_identity(context);
      break;
    case 3:
      _handle_sign_identity(context);
      break;
    case 4:
      _handle_export_identity(context);
      break;
    case 5:
      _np_switch_current_working_directory(context);
      break;
    // case x:
    //   _handle_attribute_creation(context);
    //   break;
    case 6:
      _np_print_formatted(PRINT_INFO, TEXT_BR, "Exiting program");
      break;
    default:
      _np_print_formatted(PRINT_WARNING, TEXT_BR, "Invalid choice ....");
      break;
    }
  } while (choice < 6 && choice > 0);

  np_destroy(context, true);
  return 0;
}
