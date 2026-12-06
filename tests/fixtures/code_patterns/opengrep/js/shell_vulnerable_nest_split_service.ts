// Second half of the two-file NestJS case: nothing here reads a visitor's input. The command
// comes from shell_vulnerable_nest_split_controller.ts; its first word is the program started,
// with no shell, and the marked line must be caught.
import { Injectable } from "@nestjs/common";
import { spawn } from "child_process";

@Injectable()
export class LaunchService {
  async launch(command: string) {
    const [program, ...args] = command.split(" ");
    return spawn(program, args); // expect: sf-js-shell
  }
}
