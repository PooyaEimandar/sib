use std::{mem, sync::Arc};
use winit::{
    application::ApplicationHandler,
    dpi::PhysicalSize,
    event::WindowEvent,
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop, OwnedDisplayHandle},
    window::{Window, WindowAttributes, WindowId},
};

#[cfg(target_arch = "wasm32")]
use winit::dpi::Size;

#[cfg(target_arch = "wasm32")]
use winit::event_loop::EventLoopProxy;

#[cfg(target_arch = "wasm32")]
use winit::platform::web::{EventLoopExtWebSys, WindowAttributesExtWebSys};

use crate::render::{RenderContext, RenderError, RenderResult};

#[derive(Clone, Debug)]
pub struct ExampleSettings {
    pub title: String,
    pub initial_size: PhysicalSize<u32>,
    pub power_preference: wgpu::PowerPreference,
    pub force_fallback_adapter: bool,
    pub required_features: wgpu::Features,
    /// Features enabled when the selected adapter exposes them. Unlike
    /// `required_features`, absence does not prevent device creation, allowing
    /// applications to retain a portable fallback path.
    pub optional_features: wgpu::Features,
    pub required_limits: wgpu::Limits,
    pub memory_hints: wgpu::MemoryHints,
    /// Continue calling `Example::render` against a temporary texture while the
    /// window surface is unavailable (for example, when macOS reports it as
    /// occluded). This is useful for opt-in GPU capture and test workloads.
    pub render_when_surface_unavailable: bool,
}

impl Default for ExampleSettings {
    fn default() -> Self {
        Self {
            title: "sib render example".to_owned(),
            initial_size: PhysicalSize::new(1280, 720),
            power_preference: wgpu::PowerPreference::HighPerformance,
            force_fallback_adapter: false,
            required_features: wgpu::Features::empty(),
            optional_features: wgpu::Features::empty(),
            required_limits: wgpu::Limits::downlevel_defaults(),
            memory_hints: wgpu::MemoryHints::MemoryUsage,
            render_when_surface_unavailable: false,
        }
    }
}

pub trait Example: 'static {
    fn settings(&self) -> ExampleSettings {
        ExampleSettings::default()
    }

    fn init(&mut self, _context: &mut RenderContext) -> RenderResult<()> {
        Ok(())
    }

    fn resize(&mut self, _context: &mut RenderContext, _size: PhysicalSize<u32>) {}

    fn input(&mut self, _context: &mut RenderContext, _event: &WindowEvent) -> bool {
        false
    }

    fn update(&mut self, _context: &mut RenderContext) {}

    fn render(
        &mut self,
        context: &mut RenderContext,
        view: &wgpu::TextureView,
        encoder: &mut wgpu::CommandEncoder,
    ) -> RenderResult<()>;
}

pub fn run(example: impl Example) -> RenderResult<()> {
    #[cfg(not(target_arch = "wasm32"))]
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn"))
        .try_init();

    #[cfg(target_arch = "wasm32")]
    console_error_panic_hook::set_once();

    let event_loop = EventLoop::<RenderEvent>::with_user_event().build()?;
    // Every frame requests the next one, so the loop only has to wake for
    // events. In a browser `Poll` would spin the main thread between frames.
    #[cfg(target_arch = "wasm32")]
    event_loop.set_control_flow(ControlFlow::Wait);
    #[cfg(not(target_arch = "wasm32"))]
    event_loop.set_control_flow(ControlFlow::Poll);

    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut application = Application::new(example);
        event_loop.run_app(&mut application)?;

        if let Some(error) = application.error {
            Err(error)
        } else {
            Ok(())
        }
    }

    #[cfg(target_arch = "wasm32")]
    {
        let application = Application::new(example, event_loop.create_proxy());
        event_loop.spawn_app(application);
        Ok(())
    }
}

/// What the wasm build's asynchronous start hands back to the event loop; a
/// native start is synchronous and never builds one.
#[cfg(target_arch = "wasm32")]
struct Initialized {
    context: RenderContext,
    example: Box<dyn Example>,
}

enum RenderEvent {
    #[cfg(target_arch = "wasm32")]
    Initialized(RenderResult<Initialized>),
}

enum AppState {
    New,
    #[cfg(target_arch = "wasm32")]
    Initializing,
    Running {
        context: Box<RenderContext>,
        example: Box<dyn Example>,
    },
    Failed,
}

/// The render target used while the window surface is unavailable, kept
/// across frames and rebuilt only when the surface size or format changes.
struct OffscreenTarget {
    _texture: wgpu::Texture,
    view: wgpu::TextureView,
    width: u32,
    height: u32,
    format: wgpu::TextureFormat,
}

impl OffscreenTarget {
    fn matches(&self, config: &wgpu::SurfaceConfiguration) -> bool {
        self.width == config.width && self.height == config.height && self.format == config.format
    }

    fn new(context: &RenderContext) -> Self {
        let config = &context.surface_config;
        let texture = context.device.create_texture(&wgpu::TextureDescriptor {
            label: Some("sib unavailable-surface render target"),
            size: wgpu::Extent3d {
                width: config.width,
                height: config.height,
                depth_or_array_layers: 1,
            },
            mip_level_count: 1,
            sample_count: 1,
            dimension: wgpu::TextureDimension::D2,
            format: config.format,
            usage: wgpu::TextureUsages::RENDER_ATTACHMENT,
            view_formats: &[],
        });
        Self {
            view: texture.create_view(&wgpu::TextureViewDescriptor::default()),
            _texture: texture,
            width: config.width,
            height: config.height,
            format: config.format,
        }
    }

    /// The cached view in `slot`, rebuilt if the surface changed.
    fn view<'a>(slot: &'a mut Option<Self>, context: &RenderContext) -> &'a wgpu::TextureView {
        if !slot
            .as_ref()
            .is_some_and(|target| target.matches(&context.surface_config))
        {
            *slot = None;
        }
        &slot.get_or_insert_with(|| Self::new(context)).view
    }
}

struct Application {
    settings: ExampleSettings,
    state: AppState,
    pending_example: Option<Box<dyn Example>>,
    error: Option<RenderError>,
    /// Belongs to the current device; cleared whenever the context is replaced.
    offscreen: Option<OffscreenTarget>,
    /// While the surface is occluded or timing out, redraws are paused until
    /// this instant so the event loop sleeps instead of spinning.
    #[cfg(not(target_arch = "wasm32"))]
    redraw_paused_until: Option<std::time::Instant>,
    #[cfg(target_arch = "wasm32")]
    proxy: EventLoopProxy<RenderEvent>,
}

impl Application {
    #[cfg(not(target_arch = "wasm32"))]
    fn new(example: impl Example) -> Self {
        let settings = example.settings();

        Self {
            settings,
            state: AppState::New,
            pending_example: Some(Box::new(example)),
            error: None,
            offscreen: None,
            redraw_paused_until: None,
        }
    }

    #[cfg(target_arch = "wasm32")]
    fn new(example: impl Example, proxy: EventLoopProxy<RenderEvent>) -> Self {
        let settings = example.settings();

        Self {
            settings,
            state: AppState::New,
            pending_example: Some(Box::new(example)),
            error: None,
            offscreen: None,
            proxy,
        }
    }

    fn fail(&mut self, event_loop: &ActiveEventLoop, error: RenderError) {
        tracing::error!("render application failed: {error}");
        self.error = Some(error);
        self.state = AppState::Failed;
        event_loop.exit();
    }

    fn request_redraw(&self) {
        if let AppState::Running { context, .. } = &self.state {
            context.window.request_redraw();
        }
    }

    fn window_attributes(&self) -> WindowAttributes {
        #[cfg(target_arch = "wasm32")]
        {
            let initial_size = crate::render::web::viewport_logical_size()
                .map(Size::from)
                .unwrap_or_else(|| self.settings.initial_size.into());

            Window::default_attributes()
                .with_title(self.settings.title.clone())
                .with_inner_size(initial_size)
                .with_append(true)
        }

        #[cfg(not(target_arch = "wasm32"))]
        {
            Window::default_attributes()
                .with_title(self.settings.title.clone())
                .with_inner_size(self.settings.initial_size)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn initialize(
        &mut self,
        event_loop: &ActiveEventLoop,
        window: Arc<Window>,
        display_handle: OwnedDisplayHandle,
    ) {
        let mut context =
            match pollster::block_on(RenderContext::new(window, display_handle, &self.settings)) {
                Ok(context) => context,
                Err(error) => {
                    self.fail(event_loop, error);
                    return;
                }
            };

        let Some(mut example) = self.pending_example.take() else {
            self.fail(
                event_loop,
                RenderError::message("application resumed without an example"),
            );
            return;
        };

        if let Err(error) = example.init(&mut context) {
            self.fail(event_loop, error);
            return;
        }

        self.offscreen = None;
        self.state = AppState::Running {
            context: Box::new(context),
            example,
        };
        self.request_redraw();
    }

    #[cfg(target_arch = "wasm32")]
    fn initialize(
        &mut self,
        event_loop: &ActiveEventLoop,
        window: Arc<Window>,
        display_handle: OwnedDisplayHandle,
    ) {
        let Some(mut example) = self.pending_example.take() else {
            self.fail(
                event_loop,
                RenderError::message("application resumed without an example"),
            );
            return;
        };

        let proxy = self.proxy.clone();
        let settings = self.settings.clone();
        self.state = AppState::Initializing;

        wasm_bindgen_futures::spawn_local(async move {
            let result = async {
                let mut context = RenderContext::new(window, display_handle, &settings).await?;
                example.init(&mut context)?;
                Ok(Initialized { context, example })
            }
            .await;

            let _ = proxy.send_event(RenderEvent::Initialized(result));
        });
    }

    #[cfg(target_arch = "wasm32")]
    fn accept_initialized(
        &mut self,
        event_loop: &ActiveEventLoop,
        initialized: RenderResult<Initialized>,
    ) {
        match initialized {
            Ok(Initialized { context, example }) => {
                self.offscreen = None;
                self.state = AppState::Running {
                    context: Box::new(context),
                    example,
                };
                self.request_redraw();
            }
            Err(error) => self.fail(event_loop, error),
        }
    }
}

impl ApplicationHandler<RenderEvent> for Application {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if !matches!(self.state, AppState::New) {
            return;
        }

        let window = match event_loop.create_window(self.window_attributes()) {
            Ok(window) => Arc::new(window),
            Err(error) => {
                self.fail(event_loop, error.into());
                return;
            }
        };

        let display_handle = event_loop.owned_display_handle();
        self.initialize(event_loop, window, display_handle);
    }

    // Natively no user event exists, so `event` is uninhabited and the loop unused.
    #[cfg_attr(not(target_arch = "wasm32"), allow(unused_variables))]
    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: RenderEvent) {
        match event {
            #[cfg(target_arch = "wasm32")]
            RenderEvent::Initialized(result) => self.accept_initialized(event_loop, result),
        }
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        let AppState::Running { context, example } = &mut self.state else {
            return;
        };

        if example.input(context, &event) {
            return;
        }

        match event {
            WindowEvent::CloseRequested => event_loop.exit(),
            WindowEvent::Resized(size) => {
                context.resize(size);
                example.resize(context, size);
                #[cfg(not(target_arch = "wasm32"))]
                {
                    self.redraw_paused_until = None;
                }
                context.window.request_redraw();
            }
            WindowEvent::RedrawRequested => {
                if let Err(error) = context.check_device() {
                    self.fail(event_loop, error);
                    return;
                }
                example.update(context);

                let Some(frame) = (match context.acquire_frame() {
                    Ok(frame) => frame,
                    Err(error) => {
                        self.fail(event_loop, error);
                        return;
                    }
                }) else {
                    if self.settings.render_when_surface_unavailable {
                        let view = OffscreenTarget::view(&mut self.offscreen, context);
                        let mut encoder = context.device.create_command_encoder(
                            &wgpu::CommandEncoderDescriptor {
                                label: Some("sib unavailable-surface frame encoder"),
                            },
                        );
                        if let Err(error) = example.render(context, view, &mut encoder) {
                            self.fail(event_loop, error);
                            return;
                        }
                        context.submit(encoder);
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        // Occluded, timed out, or just reconfigured after an
                        // outdated or lost surface: retry after a short sleep
                        // instead of spinning a core.
                        let until =
                            std::time::Instant::now() + std::time::Duration::from_millis(100);
                        self.redraw_paused_until = Some(until);
                        event_loop.set_control_flow(ControlFlow::WaitUntil(until));
                    }
                    #[cfg(target_arch = "wasm32")]
                    context.window.request_redraw();
                    return;
                };

                let mut encoder =
                    context
                        .device
                        .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                            label: Some("sib render frame encoder"),
                        });

                if let Err(error) = example.render(context, &frame.view, &mut encoder) {
                    self.fail(event_loop, error);
                    return;
                }

                context.submit(encoder);
                // Reconfigures afterwards if the frame was suboptimal.
                context.present(frame);
                context.window.request_redraw();
            }
            WindowEvent::Destroyed => {
                self.state = AppState::Failed;
                // Nothing left to draw to; under `ControlFlow::Poll` the loop
                // would otherwise spin forever.
                event_loop.exit();
            }
            _ => {}
        }
    }

    fn suspended(&mut self, _event_loop: &ActiveEventLoop) {
        if matches!(self.state, AppState::Running { .. }) {
            let AppState::Running { example, .. } = mem::replace(&mut self.state, AppState::Failed)
            else {
                return;
            };
            self.pending_example = Some(example);
            self.offscreen = None;
            self.state = AppState::New;
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(until) = self.redraw_paused_until {
            if std::time::Instant::now() < until {
                return;
            }
            self.redraw_paused_until = None;
            event_loop.set_control_flow(ControlFlow::Poll);
        }
        #[cfg(target_arch = "wasm32")]
        let _ = event_loop;
        self.request_redraw();
    }
}
