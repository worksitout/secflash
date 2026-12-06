// Sample for sf-js-shell, second half of a two-file case: nothing here reads a visitor's input.
// The host comes from shell_vulnerable_split_controller.ts, and the marked line must be caught.
import { exec } from "child_process";

export function pingHost(host: string) {
  exec("ping -c 1 " + host); // expect: sf-js-shell
}
