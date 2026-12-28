
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const webpack = require("webpack");

function isReleaseVersion(version) {
  return /^\d+\.\d+\.\d+$/.test(version) && version !== "0.0.0" &&
    version.split(".").every(part => String(Number(part)) === part && Number(part) <= 65535);
}

function extensionVersion(fallback) {
  const supplied = process.env.MSRC_EXT_VERSION;
  if (supplied !== undefined) {
    if (!isReleaseVersion(supplied)) throw new Error("Invalid MSRC_EXT_VERSION");
    return supplied;
  }

  // Only consider releases in this checkout's history. A source archive
  // or a shallow clone without release tags still builds offline.
  if (!fs.existsSync(path.join(__dirname, ".git"))) return fallback;
  const tags = spawnSync("git", ["tag", "--merged", "HEAD", "--sort=-version:refname", "--list", "v*.*.*"], {
    cwd: __dirname,
    encoding: "utf8",
    windowsHide: true,
  });
  if (tags.status !== 0) return fallback;
  const release = tags.stdout.split(/\r?\n/).find(tag => isReleaseVersion(tag.slice(1)));
  return release ? release.slice(1) : fallback;
}


var config = {

    "entry" : {

        "content" : "./src/entry/content/index.ts" ,

        "background" : "./src/entry/background/index.ts",

        "popup" : "./src/entry/popup/index.ts",
        "board" : "./src/entry/board/index.ts",
        "proxy" : "./src/entry/proxy/index.ts",
    } ,

    "output": {

        "path": path.resolve(__dirname, "dist"),

        "filename" : "[name].js",
    } ,

    "module" : {

        "rules" : [
            {
                "test": /\.ts$/,

                "use": [
                    {
                        "loader": "ts-loader",
                    }
                ],
            },

            {
                "test" : /\.css$/,

                "use": [

                    {
                        "loader": "style-loader",
                    },

                    {
                        "loader": "css-loader",
                        "options": {
                            "modules" : true
                        }
                    }
                ]
            }
        ]
    } ,

    "resolve" : {

        "extensions" : [

            // load .ts files as modules
            ".ts",
        ]
    },

    "optimization" : {

        "minimizer" : []
    },

    plugins: [{
      apply(compiler) {
        compiler.hooks.thisCompilation.tap("copy-static", compilation => {
          compilation.hooks.processAssets.tap({
            name: "copy-static",
            stage: webpack.Compilation.PROCESS_ASSETS_STAGE_ADDITIONAL,
          }, () => {
            const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "manifest.json"), "utf8"));
            manifest.version = extensionVersion(manifest.version);
            compilation.emitAsset("manifest.json",
              new webpack.sources.RawSource(JSON.stringify(manifest, null, 2) + "\n"));
            for (const file of ["popup.html", "board.html", "content.css"]) {
              const asset = fs.readFileSync(path.join(__dirname, "src/entry", path.parse(file).name, file));
              compilation.emitAsset(file, new webpack.sources.RawSource(asset));
            }
          });
        });
      }
    }]
}

module.exports = config