// Sample for sf-js-path, first half of a two-file case (NestJS): the query is read here and
// handed to a service the constructor injects. The file is read in
// path_vulnerable_nest_split_service.ts, where it must be caught.
import { Controller, Get, Query } from "@nestjs/common";

import { DocsService } from "./path_vulnerable_nest_split_service";

@Controller("docs")
export class DocsController {
  constructor(private readonly docs: DocsService) {}

  @Get("file")
  async file(@Query("path") path: string) {
    return this.docs.open(path);
  }
}
