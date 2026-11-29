import { Html, Head, Main, NextScript } from 'next/document';

/** Applies the saved workbench theme before first paint so a light-theme user never sees a dark flash. */
const themeScript = "try{var t=localStorage.getItem('wb-theme');if(t==='light'||t==='dark')document.documentElement.dataset.theme=t}catch(e){}";

export default function Document() {
  return <Html lang="zh-CN">
    <Head><script dangerouslySetInnerHTML={{ __html: themeScript }} /></Head>
    <body><Main /><NextScript /></body>
  </Html>;
}
