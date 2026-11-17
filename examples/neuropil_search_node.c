//
// neuropil is copyright 2016-2027 by pi-lar GmbH
// Licensed under the Open Software License (OSL 3.0), please see LICENSE file
// for details
//
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "example_helper.c"
#include "files/file.h"

#include "search/np_search.h"
#include "util/np_tree.h"

#include "np_aaatoken.h"
#include "np_keycache.h"
#include "np_legacy.h"
#include "np_log.h"
#include "np_types.h"

bool authorize(np_context *ac, struct np_token *id);
bool authenticate(np_context *ac, struct np_token *id);

int main(int argc, char **argv) {
  int ret = 0;

  char *realm      = NULL;
  char *searchpath = NULL;

  int   no_threads = 9;
  char *j_key      = NULL;
  char *proto      = "udp4";
  char *port       = NULL;
  char *hostname   = NULL;
  int   level      = -2;
  char *logpath    = ".";

  example_user_context *user_context;
  if ((user_context = parse_program_args(__FILE__,
                                         argc,
                                         argv,
                                         &no_threads,
                                         &j_key,
                                         &proto,
                                         &port,
                                         &hostname,
                                         &level,
                                         &logpath,
                                         "[-r realmname]",
                                         "[-sp searchpath]",
                                         "r:sp:",
                                         &realm,
                                         &searchpath)) == NULL) {
    exit(EXIT_FAILURE);
  }

  struct np_settings settings;
  np_default_settings(&settings);
  settings.n_threads = no_threads;

  snprintf(settings.log_file,
           255,
           "%s%s_%s.log",
           logpath,
           "/neuropil_search_node",
           port);
  settings.log_level = level;

  np_context *ac = np_new_context(&settings);
  np_set_userdata(ac, user_context);
  np_ctx_cast(ac);

  fprintf(stdout, "%-40s: %s\n", "logpath", settings.log_file);

  // np_example_save_and_load_identity(context);

  if (NULL != realm) {
    np_set_realm_name(context, realm);
    np_enable_realm_client(context);
  }

  np_set_authorize_cb(context, authorize);
  np_set_authenticate_cb(context, authenticate);

  if (np_ok != np_listen(context, proto, "localhost", atoi(port))) {
    fprintf(stderr,
            "%-40s: %s:%s:%s\n",
            "neuropil node could not listen to ",
            proto,
            hostname,
            port);
  } else {
    fprintf(stdout,
            "%-40s: %s\n",
            "node is listening on",
            np_get_connection_string(context));

    fprintf(stdout, "%-40s: ", "starting http module ... ");
    _np_http_init(context, "localhost", "31415");
    fprintf(stdout, "ok\n");

    fprintf(stdout, "%-40s: ", "starting local sysinfo server ...");
    np_sysinfo_enable_local(context);
    fprintf(stdout, "ok\n");

    np_id file_seed;
    memset(file_seed, 0, NP_FINGERPRINT_BYTES);

    fprintf(stdout, "%-40s: ", "starting search server ...");
    np_searchnode_init(context, NULL);
    fprintf(stdout, "ok\n");

    fprintf(stdout, "%-40s: ", "starting file server ...");
    // empty filename ("") only initializes the file server
    np_files_open(context, file_seed, "", true);
    fprintf(stdout, "ok\n");

    if (np_ok != np_run(context, 0.001)) {
      fprintf(stderr, "%-40s\n", "neuropil node could not run\n");
      ret = -1;
    } else {

      if (NULL != j_key) {
        fprintf(stdout, "%-40s: %s\n", "joining network", j_key);
        // join previous node
        if (np_ok != np_join(context, j_key)) {
          fprintf(stderr, "%-40s\n", "neuropil node could not join");
        }
      }

      if (np_get_status(context) == np_running) {
        // np_files_open(context, file_seed, "./test_data/articles", true);
        // np_files_open(context, file_seed, "examples", true);
        np_run(context, 0.5);
        // __np_example_helper_loop(context);
      }
    }
    // fprintfstderr, "Closing Node");

    //////////////////////////////
    // t3821
    // char search_text[] =
    //     "Japan's trade surplus grew 5.3 percent from a year earlier to 11.46
    //     " "billion dollars in February and well up from 2.88 billion dollars
    //     in " "January, the finance ministry said Tuesday."; //
    // "Lawyers for the Major League Baseball players' union and the
    // commissioner's office are discussing ways to bring about a meeting
    // between slugger Jason Giambi and doping investigator George Mitchell." \
    // "Many voters hope efforts to reunify Cyprus will carry on whoever wins
    // Sunday's presidential election in the Turkish-held north, despite
    // \"pro-settlement\" leader Mehmet Ali Talat trailing in the polls."  \
    // "President Bush's effort to limit public access to presidential records,
    // already the subject of a federal lawsuit, came under attack from Congress
    // Thursday when a California Republican announced he will fight it." \
    // "A severe water shortage in Beijing has prompted the city to again hike
    // prices, possibly by up to 20 percent, a top water official said Tuesday."
    // \
    // "John Edwards' decision this week to pull campaign resources in Nevada --
    // the same week that Barack Obama launched radio ads in the state --
    // reflects two difficulties for the Edwards candidacy: his lack of money
    // and strong union backing." \
    // "Christl Haas, the Austrian skier who won the women's downhill at the
    // 1964 Olympics, drowned while swimming at a Mediterranean resort, the
    // Austrian Embassy said. She was 57." \ "Soccer Australia officials on
    // Tuesday announced an Australian team to play Scotland in an international
    // friendly match on November 15 at Glasgow, Scotland.";

    /*
    np_attributes_t  attr = {0};
    np_searchquery_t sq   = {0};

    if (np_create_searchquery(context, &sq, search_text, &attr))
      np_search_query(context, &sq);

    struct np_data_conf search_conf      = {0};
    np_data_value       search_val_title = {0};
    search_val_title.str                 = "";

    np_tree_elem_t *tmp        = NULL;
    np_tree_t      *result_set = np_tree_create();
    if (np_search_get_resultset(context, &sq, result_set)) {
      RB_FOREACH (tmp, np_tree_s, result_set) {
        np_searchresult_t *result = tmp->val.value.v;

        struct np_data_conf conf      = {0};
        np_data_value       val_title = {0};
        if (np_data_ok !=
            np_get_data(
                (np_datablock_t *)result->result_entry->intent.attributes,
                "title",
                &conf,
                &val_title)) {
          val_title.str = "";
        }
        fprintf(stdout,
                "%5s :: %s :: %3u / %2.2f / %5s\n",
                search_val_title.str,
                tmp->key.value.s,
                result->hit_counter,
                result->level,
                val_title.str);
      }
    }
    */

    while (np_run(context, 5.0) == np_ok) {
      if (searchpath) np_files_open(context, file_seed, searchpath, true);
      // np_files_open(context, file_seed, "examples", true);
      // __np_example_helper_loop(context);
    }

    //////////////////////
    np_files_close(context, file_seed);
    np_destroy(context, false);
  }

  return ret;
}

bool authorize(np_context *ac, struct np_token *id) {
  // TODO: Make sure that id->public_key is an authenticated peer!
  fprintf(stdout,
          "authorization of '%s' issuer: %02X%02X%02X%02X%02X%02X%02X: "
          " public key: %02X%02X%02X%02X%02X%02X%02X...\n",
          id->subject,
          id->issuer[0],
          id->issuer[1],
          id->issuer[2],
          id->issuer[3],
          id->issuer[4],
          id->issuer[5],
          id->issuer[6],
          id->public_key[0],
          id->public_key[1],
          id->public_key[2],
          id->public_key[3],
          id->public_key[4],
          id->public_key[5],
          id->public_key[6]);

  if (strncmp(id->subject, "files/", 6) == 0) {
    np_files_send_authorized(ac, id);
  }
  // TODO: Make sure that id->public_key is the intended sender!
  return true;
}

bool authenticate(np_context *ac, struct np_token *id) {
  // TODO: Make sure that id->public_key is an authenticated peer!
  fprintf(stdout,
          "authentication of '%s' issuer: %02X%02X%02X%02X%02X%02X%02X: "
          "public key: %02X%02X%02X%02X%02X%02X%02X...\n",
          id->subject,
          id->issuer[0],
          id->issuer[1],
          id->issuer[2],
          id->issuer[3],
          id->issuer[4],
          id->issuer[5],
          id->issuer[6],
          id->public_key[0],
          id->public_key[1],
          id->public_key[2],
          id->public_key[3],
          id->public_key[4],
          id->public_key[5],
          id->public_key[6]);

  // TODO: Make sure that id->public_key is the intended sender!
  return true;
}
