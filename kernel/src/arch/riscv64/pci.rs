pub fn config_base(_bus: u8, _dev: u8, _func: u8) -> Option<usize> {
    None
}
pub fn port_read(_bus: u8, _dev: u8, _func: u8, _off: u16) -> u32 {
    0xffff_ffff
}
pub fn port_write(_bus: u8, _dev: u8, _func: u8, _off: u16, _val: u32) {}
pub fn msi_message() -> (u64, u32) {
    (0, 0)
}
pub fn route_intx(_line: u8) -> bool {
    false
}
pub fn map_device(_phys: u64, _len: usize) -> usize {
    0
}
