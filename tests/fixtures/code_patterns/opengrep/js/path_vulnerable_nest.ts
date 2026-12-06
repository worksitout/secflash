// Sample for sf-js-path (NestJS, Next.js route handler): must be caught on the marked lines.
import { Controller, Get, Param } from "@nestjs/common";
import { readFile } from "fs/promises";
import { createReadStream } from "fs";

@Controller("files")
export class FilesController {
  @Get(":name")
  get(@Param("name") name: string) {
    return createReadStream("./files/" + name); // expect: sf-js-path
  }
}

export async function GET(request: Request, { params }: { params: Promise<{ name: string }> }) {
  const { name } = await params;
  const data = await readFile(`./files/${name}`); // expect: sf-js-path
  return new Response(data);
}
