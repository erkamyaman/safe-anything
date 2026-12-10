class PagesController < ApplicationController
  def preview
    render html: ERB.new(params[:tpl]).result(binding)
  end

  def inline
    render inline: params[:tpl]
  end

  def greeting
    render inline: "<h1>Hello #{params[:name]}</h1>"
  end

  def fixed
    render inline: "<h1>Hello <%= name %></h1>", locals: { name: params[:name] }
  end

  def page
    ERB.new(File.read("page.erb")).result_with_hash(name: params[:name])
  end
end
render inline: "<h1>\#{params[:name]}</h1>"
ERB.new("<h1>\#{params[:name]}</h1>")
