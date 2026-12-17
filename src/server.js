import { createServer } from "node:http";
import { analyzeUrl } from "./analyzer.js";

const PORT=Number.parseInt(process.env.PORT??"8080",10);
const HOST=process.env.HOST??"0.0.0.0";
const MAX_BODY=8192;

function send(res,status,data){
  res.writeHead(status,{"content-type":"application/json; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff","referrer-policy":"no-referrer"});
  res.end(JSON.stringify(data));
}

const server=createServer(async(req,res)=>{
  if(req.method==="GET" && req.url==="/health") return send(res,200,{status:"ok",service:"Last Win Shield API",version:"0.1.0"});
  if(req.method==="POST" && req.url==="/api/v1/analyze-url"){
    let body="";
    try {
      for await(const chunk of req){body+=chunk;if(Buffer.byteLength(body)>MAX_BODY)return send(res,413,{error:"Request body too large."});}
      const data=JSON.parse(body||"{}");
      if(typeof data.url!=="string") return send(res,400,{error:"Поле url обязательно и должно быть строкой."});
      return send(res,200,analyzeUrl(data.url));
    } catch { return send(res,400,{error:"Некорректный JSON."}); }
  }
  return send(res,404,{error:"Not found"});
});

server.listen(PORT,HOST,()=>console.log(`Last Win Shield API listening on ${HOST}:${PORT}`));
for(const signal of ["SIGINT","SIGTERM"]) process.on(signal,()=>server.close(()=>process.exit(0)));
