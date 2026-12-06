// Sample for sf-js-path and sf-js-shell: must stay quiet. The service keeps the path inside its
// folder and runs a fixed program with the visitor's text as an argument only.
import { Controller, Get, Injectable, Query } from "@nestjs/common";
import { spawn } from "child_process";
import * as fs from "fs";
import * as path from "path";

const ROOT = path.resolve("docs");

@Injectable()
export class SafeDocsService {
  async open(file: string) {
    const full = path.resolve(ROOT, path.basename(file));
    return fs.createReadStream(full);
  }

  async count(word: string) {
    return spawn("grep", ["-c", word, "index.txt"]);
  }
}

@Controller("safe-docs")
export class SafeDocsController {
  constructor(private readonly docs: SafeDocsService) {}

  @Get("file")
  async file(@Query("path") file: string) {
    return this.docs.open(file);
  }

  @Get("count")
  async count(@Query("word") word: string) {
    return this.docs.count(word);
  }
}
