const {
    app,
    BrowserWindow,
    ipcMain,
    dialog
} = require("electron");

const path = require("path");

function createWindow() {
    const win = new BrowserWindow({
        width: 1100,
        height: 750,
        minWidth: 900,
        minHeight: 600,
        backgroundColor: "#f8fafc",
        webPreferences: {
            preload: path.join(__dirname, "preload.js"),
            contextIsolation: true,
            nodeIntegration: false,
            sandbox: false
        }
    });

    win.loadFile("index.html");
}

app.whenReady().then(() => {

    createWindow();

    app.on("activate", () => {
        if (BrowserWindow.getAllWindows().length === 0) {
            createWindow();
        }
    });
});

app.on("window-all-closed", () => {
    if (process.platform !== "darwin") {
        app.quit();
    }
});

ipcMain.handle("save-license", async (_, content) => {

    const result = await dialog.showSaveDialog({
        title: "Save Tolera License",
        defaultPath: "license.lic",
        filters: [
            {
                name: "Tolera License",
                extensions: ["lic"]
            }
        ]
    });

    if (result.canceled || !result.filePath) {
        return {
            success: false,
            canceled: true
        };
    }

    const fs = require("fs");

    fs.writeFileSync(
        result.filePath,
        content,
        "utf8"
    );

    return {
        success: true,
        path: result.filePath
    };
});