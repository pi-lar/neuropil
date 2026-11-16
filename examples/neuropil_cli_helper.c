#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/termios.h>
#include <unistd.h>

#include "sodium.h"

#include "neuropil.h"

#include "np_legacy.h"

static char _current_working_directory[PATH_MAX] = {0};

// functions to en/dis-able the terminal echo
void _disable_echo() {
  struct termios t;
  tcgetattr(STDIN_FILENO, &t);
  t.c_lflag &= ~ECHO;
  tcsetattr(STDIN_FILENO, TCSANOW, &t);
}
void _enable_echo() {
  struct termios t;
  tcgetattr(STDIN_FILENO, &t);
  t.c_lflag |= ECHO;
  tcsetattr(STDIN_FILENO, TCSANOW, &t);
}

enum np_printf_type {
  LINE,
  TEXT,
  TEXT_BR,
  MENUOPTION,
  HEADER,
  INPUT,
};

enum np_printf_level { PRINT_INFO, PRINT_SUCCESS, PRINT_ERROR, PRINT_WARNING };

#define ANSI_COLOR_RED    "\x1b[31m"
#define ANSI_COLOR_GREEN  "\x1b[32m"
#define ANSI_COLOR_YELLOW "\x1b[33m"
#define ANSI_COLOR_BOLD   "\x1b[1m"
#define ANSI_COLOR_RESET  "\x1b[0m"

// Helper function to print formatted output with three columns
void _np_print_formatted(enum np_printf_level log_level,
                         enum np_printf_type  log_type,
                         const char          *format,
                         ...) {
  // Format the variable arguments
  va_list args;
  va_start(args, format);

  // Create buffer for the formatted message
  char buffer[1024];
  vsnprintf(buffer, sizeof(buffer), format, args);
  va_end(args);

  char log_level_colored[16];
  bool use_stderr = false;

  switch (log_level) {
  case PRINT_ERROR:
    use_stderr = true;
    snprintf(log_level_colored,
             16,
             ANSI_COLOR_RED "\n%-8s" ANSI_COLOR_RESET,
             "ERROR");
    break;
  case PRINT_WARNING:
    snprintf(log_level_colored,
             16,
             ANSI_COLOR_YELLOW "%-8s" ANSI_COLOR_RESET,
             "WARNING");
    break;
  case PRINT_SUCCESS:
    snprintf(log_level_colored,
             16,
             ANSI_COLOR_GREEN "%-8s" ANSI_COLOR_RESET,
             "SUCCESS");
    break;
  case PRINT_INFO:
    snprintf(log_level_colored,
             16,
             ANSI_COLOR_RESET "%-8s" ANSI_COLOR_RESET,
             "INFO");
    break;
  default:
    snprintf(log_level_colored,
             16,
             ANSI_COLOR_RESET "%-8s" ANSI_COLOR_RESET,
             "");
    break;
  }
  // Print in three-columns: log_level (6 chars) | log type | message
  switch (log_type) {
  case (LINE):
    fprintf(use_stderr ? stderr : stdout,
            "%-16s | --- | %-128s\n",
            log_level_colored,
            "---");
    break;
  case (TEXT):
    fprintf(use_stderr ? stderr : stdout, "%-128s\r", " ");
    fprintf(use_stderr ? stderr : stdout,
            "%-16s |     | %s\r",
            log_level_colored,
            buffer);
    break;
  case (TEXT_BR):
    fprintf(use_stderr ? stderr : stdout,
            "%-16s |     | %s\n",
            log_level_colored,
            buffer);
    break;
  case (MENUOPTION):
    fprintf(use_stderr ? stderr : stdout,
            "%-16s | --> | %s\n",
            log_level_colored,
            buffer);
    break;
  case (HEADER):
    fprintf(use_stderr ? stderr : stdout,
            "\n%-16s | --- | " ANSI_COLOR_BOLD "%s" ANSI_COLOR_RESET "\n",
            log_level_colored,
            buffer);
    break;
  case (INPUT):
    fprintf(stdout, "%-16s | <-- | %s: ", log_level_colored, buffer);
    break;
  default:
    break;
  }
}

// checks whether the provides string contains 64 characters of hex (0-9, a-f)
enum np_return _np_check_fingerprint_format(char fp_input[65]) {
  enum np_return ret                = np_ok;
  fp_input[strcspn(fp_input, "\n")] = 0; // Remove newline
  if (strlen(fp_input) != 64) {
    _np_print_formatted(
        PRINT_ERROR,
        TEXT,
        "Invalid fingerprint format. Should be 64 hex characters.");
    {
      return np_invalid_argument;
    };
  }
  unsigned long hex_count = strspn(fp_input, "0123456789abcdef");
  if (hex_count != 64) {
    _np_print_formatted(
        PRINT_ERROR,
        TEXT,
        "Invalid fingerprint format. Should be 64-hex characters.");
    {
      return np_invalid_argument;
    };
  }
  return ret;
}

// function to get password input from user
#define MAX_PASSPHRASE_SIZE 256

// Returns: np_ok on success, np_invalid_argument on bad user input
enum np_return _get_passphrase_input(np_id *passphrase) {

  _np_print_formatted(PRINT_INFO,
                      INPUT,
                      "Enter your passphrase (minimum 16 characters)");

  _disable_echo();

  char input[MAX_PASSPHRASE_SIZE]; // extra space for safety
  fgets(input, sizeof(input), stdin);
  size_t input_length = strcspn(input, "\n");
  if (input_length >= MAX_PASSPHRASE_SIZE || input_length < 16) {
    _np_print_formatted(PRINT_ERROR,
                        TEXT,
                        "please use min. 16 characters and max. 256 characters "
                        "for your passphrase string");
    return np_invalid_argument;
  }
  input[input_length] = '\0'; // Remove newline

  // check for usage of numbers, lower/uppercase and special characters
  size_t lc = strcspn(input, "abcdefghijklmnopqrstuvwxyz");
  size_t uc = strcspn(input, "ABCDEFGHIJKLMNOPQRSTUVWXYZ");
  size_t n  = strcspn(input, "0123456789");
  size_t sc = strcspn(input, "!§$%&/()=?-_#'.:,;+*");

  if (lc == input_length || uc == input_length || n == input_length ||
      sc == input_length) {
    _np_print_formatted(PRINT_ERROR,
                        TEXT,
                        "please use mixed characters in your passphrase "
                        "string");
    return np_invalid_argument;
  }

  // Hash the passphrase to get the key bytes
  np_get_id(passphrase, input, input_length);

  // erase memory before freeing it
  randombytes_buf(input, MAX_PASSPHRASE_SIZE);

  _enable_echo();
  _np_print_formatted(PRINT_SUCCESS,
                      TEXT,
                      "Passphrase accepted and hashed successfully\n");
  return np_ok;
}

// helper function to print out the details of a token
void _np_print_token_info(np_context *context, struct np_token *token) {

  char uuid_str[NP_UUID_BYTES * 2 + 1] = {0};
  sodium_bin2hex(uuid_str,
                 NP_UUID_BYTES * 2 + 1,
                 (unsigned char *)token->uuid,
                 NP_UUID_BYTES);
  _np_print_formatted(PRINT_INFO, TEXT_BR, "UUID            : %32s", uuid_str);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "Subject         : %s",
                      token->subject);

  char realm_str[65] = {0};
  np_id_str(realm_str, token->realm);
  _np_print_formatted(PRINT_INFO, TEXT_BR, "Realm           : %s", realm_str);
  char audience_str[65] = {0};
  np_id_str(audience_str, token->audience);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "Audience        : %s",
                      audience_str);

  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "Issued at       : %.0f",
                      token->issued_at);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "Expires at      : %.0f (%.1f days from now)",
                      token->expires_at,
                      (token->expires_at - np_time_now()) / 86400.0);
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "Not valid before: %.0f (%.1f hours from now)",
                      token->not_before,
                      (token->not_before - np_time_now()) / 3600.0);
  _np_print_formatted(PRINT_INFO, LINE, "");
}

// asks the user for a working directory and checks if it exists
enum np_return _np_get_working_directory(NP_UNUSED np_context *context,
                                         char directory[PATH_MAX]) {

  _np_print_formatted(PRINT_INFO,
                      INPUT,
                      "%s",
                      "Enter directory to load data from");
  char input[PATH_MAX] = {0};
  fgets(input, sizeof(input), stdin);
  input[strcspn(input, "\n")] = 0; // Remove newline
  memset(directory, 0, PATH_MAX);
  memcpy(directory, &input, PATH_MAX);
  // check whether the directory exists
  struct stat _d_info = {0};
  if (0 == stat(directory, &_d_info)) {
    if (S_ISDIR(_d_info.st_mode)) return np_ok;
  }
  memset(directory, 0, PATH_MAX);
  return np_invalid_argument;
}

void _np_switch_current_working_directory(np_context *context) {

  _np_print_formatted(PRINT_INFO, LINE, "");
  _np_print_formatted(PRINT_INFO,
                      TEXT_BR,
                      "%s: %s",
                      "Current directory name",
                      _current_working_directory);

  _np_get_working_directory(context, _current_working_directory);
}
