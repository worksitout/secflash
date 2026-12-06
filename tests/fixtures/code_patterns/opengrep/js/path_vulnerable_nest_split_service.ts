// Second half of the two-file NestJS case: nothing here reads a visitor's input. The path comes
// from path_vulnerable_nest_split_controller.ts. A test for a fixed beginning (startsWith("/"))
// only picks a branch; the marked lines must be caught.
import { Injectable } from "@nestjs/common";
import * as fs from "fs";

@Injectable()
export class DocsService {
  async open(file: string) {
    if (file.startsWith("/")) {
      return fs.createReadStream(file); // expect: sf-js-path
    }
    return fs.createReadStream("./docs/" + file); // expect: sf-js-path
  }
}
