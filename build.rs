fn main() {
    // Ícone e nome amigável no executável do Windows (sem custo).
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("portable/db-universal.ico");
        res.set("ProductName", "DB Universal");
        res.set("FileDescription", "DB Universal — seus arquivos guardados");
        res.set("OriginalFilename", "DB Universal.exe");
        if let Err(error) = res.compile() {
            println!("cargo:warning=não consegui embutir o ícone: {error}");
        }
    }
    println!("cargo:rerun-if-changed=portable/db-universal.ico");
}
