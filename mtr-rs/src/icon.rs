use std::sync::Arc;

use eframe::egui::IconData;

const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");

pub fn load_app_icon() -> Option<Arc<IconData>> {
    eframe::icon_data::from_png_bytes(ICON_PNG).ok().map(Arc::new)
}
