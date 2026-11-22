// pyo3's version / build cfgs (`Py_3_12`, `Py_GIL_DISABLED`) for the Python modes (src/python).
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(feature = "python")]
    pyo3_build_config::use_pyo3_cfgs();
    #[cfg(not(feature = "python"))]
    {
        println!("cargo:rustc-check-cfg=cfg(Py_3_12)");
        println!("cargo:rustc-check-cfg=cfg(Py_GIL_DISABLED)");
    }
}
