//
// SPDX-FileCopyrightText: 2016-2027 by pi-lar GmbH
// SPDX-License-Identifier: OSL-3.0
//
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include "daemonize.c"

#include "neuropil.h"
#include "neuropil_cli_helper.c"
#include "neuropil_log.h"

#include "bootstrap_node/np_bootstrap.h"
#include "identity/np_identity.h"
#include "identity/np_keystore.h"

#include "np_log.h"
#include "np_types.h"
#include "np_util.h"

// Global context for signal handling
np_context *global_context = NULL;

void signal_handler(int signal) {
  if (global_context != NULL) {
    _np_print_formatted(PRINT_INFO,
                        TEXT_BR,
                        "Received signal %d, shutting down bootstrap node...",
                        signal);
    np_destroy(global_context, true);
  }
  exit(EXIT_SUCCESS);
}

int main(int argc, char **argv) {
  int ret = EXIT_SUCCESS;

  bool     mandatory_realm    = false;
  bool     run_as_daemon      = false;
  np_id    realm              = {0};
  uint8_t  leafset_size       = 17; // Default value
  np_id    passphrase         = {0};
  char     log_file[512]      = "/var/log/np_bootstrap.log"; // Default value
  char     keystore_name[256] = "urn:np:bootstrap:keystore:v1";
  char     identity_directory[256] = "./.neuropil";
  char     keystore_directory[256] = "./.neuropil";
  char     host[256]               = "localhost";
  uint8_t  n_threads               = 5; // Default value
  uint64_t log_level =
      LOG_ERROR | LOG_WARNING | LOG_GLOBAL | LOG_MISC; // Default value
  int16_t default_port   = 31415;
  char    bind_type[256] = "udp4";

  _np_print_formatted(PRINT_INFO,
                      HEADER,
                      "Neuropil(TM) CyberSecurity Mesh (%s) - bootstrap node",
                      NEUROPIL_RELEASE);
  _np_print_formatted(PRINT_INFO, TEXT_BR, "%s", NEUROPIL_TRADEMARK);
  _np_print_formatted(PRINT_INFO, TEXT_BR, "%s", NEUROPIL_COPYRIGHT);

  _np_print_formatted(PRINT_INFO, LINE, "%s", "");

  int opt;
  while ((opt = getopt(argc, argv, "b:d:f:h:l:i:k:p:s:t:r:v:")) != -1) {
    switch (opt) {
    case 'b':
      snprintf(bind_type, 256, "%s", optarg);
      break;
    case 'd':
      run_as_daemon = true;
      break;
    case 'f':
      snprintf(log_file, 512, "%s", optarg);
      break;
    case 'h':
      snprintf(host, 256, "%s", optarg);
      break;
    case 'i':
      snprintf(identity_directory, 256, "%s", optarg);
      break;
    case 'k':
      snprintf(keystore_directory, 256, "%s", optarg);
      break;
    case 'l':
      leafset_size = atoi(optarg);
      break;
    case 'p':
      default_port = atoi(optarg);
      break;
    case 'r':
      np_str_id(&realm, optarg);
      mandatory_realm = true;
      break;
    case 's':
      snprintf(keystore_name, 256, "%s", optarg);
      break;
    case 't':
      n_threads = atoi(optarg);
      break;
    case 'v': {
      uint16_t _log_level = atoi(optarg);
      if (_log_level > 0) // only error log
        log_level = LOG_NONE | LOG_GLOBAL | LOG_MISC | LOG_ERROR;
      if (_log_level > 1) // this is the default
        log_level == LOG_NONE | LOG_GLOBAL | LOG_MISC | LOG_ERROR | LOG_WARNING;
      if (_log_level > 2) log_level |= LOG_INFO;
      if (_log_level > 3) log_level |= LOG_DEBUG;
      if (_log_level > 4) log_level |= LOG_TRACE;
    } break;
    default:
      _np_print_formatted(
          PRINT_ERROR,
          TEXT_BR,
          "Usage: %s [-i identity directory] [-k keystore directory] [-s "
          "keystore identifier] [-h host or ip] [-r realm] [-l leafset_size] "
          "[-v log_level] [-f log_file] [-t thread count] [-p port] [-b bind "
          "type] [-d run as daemon]",
          argv[0]);
      exit(EXIT_FAILURE);
    }
  }

  char realm_buffer[65] = {0};
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%-20s: %s",
                      "realm",
                      mandatory_realm ? np_id_str(realm_buffer, realm)
                                      : "not specified");
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%-20s: %s",
                      "identity directory",
                      identity_directory);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%-20s: %s",
                      "keystore directory",
                      keystore_directory);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%-20s: %s",
                      "keystore name",
                      keystore_name);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%-20s: %" PRIu8 "",
                      "leafset size",
                      leafset_size);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%-20s: %" PRIx64 "",
                      "log level",
                      log_level);
  _np_print_formatted(PRINT_INFO, TEXT_BR, "%-20s: %s", "log file", log_file);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%-20s: %" PRIu8 "",
                      "number of threads",
                      n_threads);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%-20s: %" PRIu16 "",
                      "port number",
                      default_port);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%-20s: %" PRIu16 "",
                      "bind type",
                      bind_type);
  _np_print_formatted(PRINT_INFO, TEXT_BR, "%-20s: %s", "hostname", host);
  _np_print_formatted(PRINT_INFO, TEXT_BR, "");
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "startup in %s mode ",
                      run_as_daemon == true ? "daemon" : "console");

  // Set up signal handlers for graceful shutdown
  signal(SIGINT, signal_handler);
  signal(SIGTERM, signal_handler);

  // Initialize neuropil settings
  struct np_settings settings;
  np_default_settings(&settings);
  settings.n_threads = 5; // Use 4 worker threads
  settings.log_level = log_level;
  snprintf(settings.log_file, 255, "%s", log_file);

  // Create neuropil context
  np_context *context = np_new_context(&settings);
  if (context == NULL) {
    _np_print_formatted(PRINT_ERROR,
                        TEXT_BR,
                        "Failed to create neuropil context");
    return EXIT_FAILURE;
  }
  global_context = context;

  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%s",
                      "bootstrap node loading own digital identity");
  // Step 1: Password input for security
  if (_get_passphrase_input(&passphrase) != np_ok) {
    _np_print_formatted(PRINT_ERROR, TEXT_BR, "failed to get password input");
    return EXIT_FAILURE;
  }

  // Step 2: Check whether a digital identity can be loaded from file
  struct np_token identity    = np_new_identity(context, 0.0, NULL);
  np_id           identity_fp = {0};

  // Try to load existing identity
  if (np_ok != np_identity_load_secretkey(context,
                                          identity_directory,
                                          &identity_fp,
                                          passphrase,
                                          &identity)) {
    _np_print_formatted(PRINT_ERROR,
                        TEXT_BR,
                        "no existing secret key found, to create it use the "
                        "neuropil_identity program");
    np_destroy(context, true);
    return EXIT_FAILURE;
  }

  // Step 3: Load the identity token
  if (np_ok !=
      np_identity_load_token(context,
                             identity_directory,
                             (unsigned char *)&identity_fp,
                             passphrase,
                             &identity) != np_ok) {
    _np_print_formatted(PRINT_ERROR,
                        TEXT_BR,
                        "no existing token found, to create it use the "
                        "neuropil_identity program");
    np_destroy(context, true);
    return EXIT_FAILURE;
  }

  // Step 2: Initialize a new Neuropil node
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%s",
                      "bootstrap node initializing context and network layer");

  // Check whether a keystore for authenticating client nodes exists and
  // use it
  np_id keystore_id = {0};
  np_get_id(&keystore_id, keystore_name, strnlen(keystore_name, 255));

  _np_print_formatted(PRINT_INFO, TEXT, "%s", "now loading keystore");
  // Loading an existing or creating a new keystore
  if (np_ok !=
      np_keystore_init(context, keystore_id, keystore_directory, passphrase)) {
    _np_print_formatted(PRINT_ERROR, TEXT_BR, "failed to create/load keystore");
    np_destroy(context, true);
    return EXIT_FAILURE;
  }
  if (np_ok != np_keystore_load_identities(context, keystore_id)) {
    _np_print_formatted(PRINT_ERROR,
                        TEXT_BR,
                        "failed to load identities from keystore");
    np_destroy(context, true);
    return EXIT_FAILURE;
  }
  _np_print_formatted(
      PRINT_INFO,
      TEXT,
      "%s",
      "successfully initialized keystore and loaded identities");

  // Step 4: Initialize the "bootstrap_node" framework module
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%s",
                      "initializing bootstrap module");

  // listen on the interface so that the bootstrap node can use it
  if (np_ok != np_listen(context, bind_type, host, default_port)) {
    _np_print_formatted(PRINT_ERROR,
                        TEXT_BR,
                        "failed to listen on port %s:%d",
                        host,
                        default_port);
    np_destroy(context, true);
    return EXIT_FAILURE;
  }

  // Initialize bootstrap node in server mode
  if (np_ok !=
      np_bootstrap_init(context, BOOTSTRAP_SERVER, keystore_id, &identity)) {
    _np_print_formatted(PRINT_ERROR,
                        TEXT_BR,
                        "failed to initialize bootstrap node module");
    np_destroy(context, true);
    return EXIT_FAILURE;
  }

  // potentially save the digital identity again, because now the real ip
  // address has been added to the attributes
  if (np_ok != np_identity_save_token(context,
                                      identity_directory,
                                      passphrase,
                                      &identity)) {
    _np_print_formatted(PRINT_ERROR,
                        TEXT_BR,
                        "failed to save bootstrap identity token");
    np_destroy(context, true);
    return EXIT_FAILURE;
  }

  // Step 5: Run the bootstrap node in an endless loop (as a daemon process)
  if (run_as_daemon) {
    np_daemonize(NP_DAEMON_NO_CHROOT);
    _np_print_formatted(PRINT_INFO,
                        TEXT_BR,
                        "%s",
                        "entering bootstrap node daemon loop...");
  } else {
    _np_print_formatted(PRINT_INFO,
                        TEXT_BR,
                        "%s",
                        "entering bootstrap node endless loop...");
  }

  // Start the neuropil event loop
  if (np_ok != np_run(context, 0.001)) {
    _np_print_formatted(PRINT_ERROR, TEXT_BR, "failed to start event loop");
    np_destroy(context, true);
    return EXIT_FAILURE;
  }

  // Main daemon loop - runs indefinitely until shutdown
  char    spinner[5]     = "|/-\\";
  uint8_t spinning_index = 0;
  while (np_ok == np_run(context, 60.0)) {
    // log that we're still running
    _np_print_formatted(PRINT_INFO,
                        TEXT,
                        "%s ... %c",
                        "bootstrap node running normally",
                        spinner + (spinning_index++ % 4));
  }

  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%s",
                      "bootstrap node shutdown complete");
  return ret;
}
