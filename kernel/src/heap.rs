//! Kernel heap: talc, grown on demand by mapping fresh frames, so it only holds the RAM it needs.

use core::alloc::Layout;
use core::ptr::NonNull;

use spin::mutex::SpinMutex;
use talc::TalcLock;
use talc::base::Talc;
use talc::base::binning::Binning;
use talc::source::Source;

use crate::{arch, mm};

const MIN_GROW: usize = 64 * 1024;
/// Virtual space reserved for the heap; physical use is only what has been grown into.
const MAX_SIZE: usize = 64 << 30;
const PAGE: usize = mm::PAGE_SIZE as usize;

// Must not allocate from interrupt handlers (spinlock without IRQ masking).
#[global_allocator]
static HEAP: TalcLock<SpinMutex<()>, Grow> = TalcLock::new(Grow { end: None, size: 0 });

#[derive(Debug)]
struct Grow {
    end: Option<NonNull<u8>>,
    size: usize,
}

unsafe impl Send for Grow {}

unsafe impl Source for Grow {
    fn acquire<B: Binning>(talc: &mut Talc<Self, B>, layout: Layout) -> Result<(), ()> {
        // Header overhead isn't counted; if it doesn't fit, talc calls acquire again and we grow more.
        let want = (layout.size() + layout.align())
            .max(MIN_GROW)
            .next_multiple_of(PAGE);
        let want = want.min(MAX_SIZE - talc.source.size);
        let mut grown = 0;
        while grown < want {
            let Some(frame) = mm::alloc_frame() else {
                break;
            };
            if arch::map_page(arch::HEAP_BASE + talc.source.size + grown, frame).is_err() {
                unsafe { mm::free_frame(frame) };
                break;
            }
            grown += PAGE;
        }
        if grown == 0 {
            return Err(());
        }
        talc.source.size += grown;
        let top = (arch::HEAP_BASE + talc.source.size) as *mut u8;
        let end = match talc.source.end {
            None => unsafe { talc.claim(arch::HEAP_BASE as *mut u8, talc.source.size) }.ok_or(())?,
            Some(end) => unsafe { talc.extend(end, top) },
        };
        talc.source.end = Some(end);
        Ok(())
    }
}
