// Rmail web client: mailbox sign-in, folders, message list, reading pane and
// message actions over /api/v1/user/*. The session token lives in this tab's
// sessionStorage only (cleared on sign-out or a 401).
//
// Entry module: importing evaluates every module (declarations only), then the
// boot() calls run their side effects in the order the sections had in one file.
import { boot as boot_signin } from "/assets/web-signin.js";
import { boot as boot_list } from "/assets/web-list.js";
import { boot as boot_commands } from "/assets/web-commands.js";
import { boot as boot_calendar } from "/assets/web-calendar.js";
import { boot as boot_todo } from "/assets/web-todo.js";
import { boot as boot_contacts } from "/assets/web-contacts.js";
import { boot as boot_shell } from "/assets/web-shell.js";

boot_signin();
boot_list();
boot_commands();
boot_calendar();
boot_todo();
boot_contacts();
boot_shell();
