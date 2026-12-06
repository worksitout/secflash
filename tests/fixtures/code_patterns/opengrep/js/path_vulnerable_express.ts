// Sample for sf-js-path (Express, the request taken apart in the signature, through a helper):
// must be caught on the marked lines.
import path from "path";
import { type NextFunction, type Request, type Response } from "express";

export function serve() {
  return ({ params }: Request, res: Response, next: NextFunction) => {
    verify(params.file, res, next);
  };
}

function verify(file: string, res: Response, next: NextFunction) {
  if (file.endsWith(".md")) {
    res.sendFile(path.resolve("ftp/", file)); // expect: sf-js-path
  } else {
    next(new Error("no"));
  }
}
