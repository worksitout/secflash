// Sample for sf-js-shell, first half of a two-file case (NestJS): the command is read here and
// handed to a service the constructor injects. The program is started in
// shell_vulnerable_nest_split_service.ts, where it must be caught.
import { Controller, Get, Query } from "@nestjs/common";

import { LaunchService } from "./shell_vulnerable_nest_split_service";

@Controller("launch")
export class LaunchController {
  constructor(private readonly launcher: LaunchService) {}

  @Get()
  async run(@Query("command") command: string) {
    return this.launcher.launch(command);
  }
}
