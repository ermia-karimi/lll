const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("toleraAPI", {

    saveLicense: async (content) => {
        return await ipcRenderer.invoke(
            "save-license",
            content
        );
    }

});