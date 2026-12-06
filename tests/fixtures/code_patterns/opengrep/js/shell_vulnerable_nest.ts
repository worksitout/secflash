// Sample for sf-js-shell (NestJS and Next.js): must be caught on the marked lines.
import { Controller, Get, Query } from "@nestjs/common";
import { execSync } from "child_process";

@Controller("tools")
export class ToolsController {
  @Get("dig")
  dig(@Query("host") host: string) {
    return execSync("dig " + host).toString(); // expect: sf-js-shell
  }
}

export async function POST(request: Request) {
  const { name } = await request.json();
  execSync(`git log --author=${name}`); // expect: sf-js-shell
  return new Response("ok");
}
